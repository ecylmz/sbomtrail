"""Credential-free diagnostics for complete or interrupted discovery caches.

This module inventories frozen query checkpoints and immutable request receipts.
It never constructs a candidate union, yield curve, overlap matrix, or saturation
claim. Runtime timestamps remain confined to a separate diagnostic detail file.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.discovery import DiscoveryConfig, QueryDefinition
from sbomtrail.revision.evidence_ledger import canonical_json
from sbomtrail.revision.github_discovery import DiscoveryCheckpointStore, QueryRetrieval

_CHECKPOINT_FIELDS: Final = frozenset(
    {
        "schema_version",
        "config_sha256",
        "query_id",
        "memberships",
        "start_boundaries",
        "end_boundaries",
    }
)
_RETRYABLE_STATUSES: Final = frozenset({429, 500, 502, 503, 504})


class DiscoveryDiagnosticError(RuntimeError):
    """Raised when diagnostics cannot safely inspect the supplied cache."""


@dataclass(frozen=True)
class QueryCheckpointDiagnostic:
    query_id: str
    channel: str
    status: str
    reason_code: str | None
    membership_count: int | None
    partition_count: int | None
    drift_stable: bool | None


@dataclass(frozen=True)
class RuntimeAttempt:
    manifest_file: str
    record_id: str
    query_id: str | None
    partition_id: str | None
    page: int | None
    status_code: int | None
    logical_request_id: str | None
    attempt_ordinal: int | None
    incomplete_results: bool | None
    over_result_cap: bool | None
    retry_signal: bool | None
    body_state: str
    manifest_state: str
    reason_code: str | None
    started_at: str | None
    completed_at: str | None


@dataclass(frozen=True)
class DiscoveryRunDiagnostics:
    scientific_summary: Mapping[str, Any]
    runtime_detail: Mapping[str, Any]

    @property
    def complete(self) -> bool:
        return bool(self.scientific_summary["status"] == "COMPLETE")


def inspect_discovery_cache(
    *,
    config: DiscoveryConfig,
    cache_root: Path,
) -> DiscoveryRunDiagnostics:
    """Inspect checkpoints and receipts without credentials or network access."""
    checkpoints, unexpected = _inspect_checkpoints(config, cache_root / "checkpoints")
    attempts, request_summary, runtime_inventory = _inspect_requests(config, cache_root)
    valid_count = sum(row.status == "VALID" for row in checkpoints)
    missing_ids = [row.query_id for row in checkpoints if row.status == "MISSING"]
    invalid = [
        {"query_id": row.query_id, "reason_code": row.reason_code}
        for row in checkpoints
        if row.status == "INVALID"
    ]
    reason_codes: list[str] = []
    if missing_ids:
        reason_codes.append("MISSING_CHECKPOINTS")
    if invalid:
        reason_codes.append("INVALID_CHECKPOINTS")
    status = "COMPLETE" if valid_count == len(config.queries) else "DISCOVERY_INCOMPLETE"
    warnings: list[str] = []
    if unexpected:
        warnings.append("UNEXPECTED_CHECKPOINT_FILES")
    if request_summary["invalid_manifest_count"]:
        warnings.append("INVALID_REQUEST_MANIFESTS")
    if request_summary["missing_body_count"]:
        warnings.append("REQUEST_BODIES_MISSING")
    if request_summary["orphan_body_count"]:
        warnings.append("ORPHAN_RESPONSE_BODIES")
    if request_summary["body_hash_mismatch_count"]:
        warnings.append("RESPONSE_BODY_HASH_MISMATCH")

    scientific_summary: dict[str, Any] = {
        "schema_version": 1,
        "status": status,
        "reason_codes": sorted(reason_codes),
        "warning_codes": sorted(warnings),
        "discovery_config_sha256": config.sha256,
        "expected_query_count": len(config.queries),
        "expected_query_ids": [query.query_id for query in config.queries],
        "valid_checkpoint_count": valid_count,
        "missing_query_ids": missing_ids,
        "invalid_checkpoints": invalid,
        "unexpected_checkpoint_files": unexpected,
        "incomplete_query_families": _incomplete_families(config, checkpoints),
        "per_query_checkpoints": [
            {
                "query_id": row.query_id,
                "channel": row.channel,
                "status": row.status,
                "reason_code": row.reason_code,
                "membership_count": row.membership_count,
                "partition_count": row.partition_count,
                "drift_stable": row.drift_stable,
            }
            for row in checkpoints
        ],
        "raw_request_diagnostics": request_summary,
        "candidate_outputs_authorized": status == "COMPLETE",
        "candidate_union_materialized": False,
        "saturation_outputs_materialized": False,
    }
    runtime_detail: dict[str, Any] = {
        "schema_version": 1,
        "purpose": "NON_SCIENTIFIC_RUNTIME_DIAGNOSTICS",
        "attempts": [_attempt_row(row) for row in attempts],
        **runtime_inventory,
    }
    _assert_scientific_summary_safe(scientific_summary)
    return DiscoveryRunDiagnostics(scientific_summary, runtime_detail)


def write_discovery_run_diagnostics(
    *,
    destination: Path,
    diagnostics: DiscoveryRunDiagnostics,
    code_commit: str,
) -> dict[str, str]:
    """Atomically write deterministic summary, runtime detail, and hash manifest."""
    if not code_commit.strip():
        raise DiscoveryDiagnosticError("code_commit must be non-empty")
    destination.mkdir(parents=True, exist_ok=True)
    summary_text = (
        json.dumps(diagnostics.scientific_summary, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    )
    runtime_text = (
        json.dumps(diagnostics.runtime_detail, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    )
    summary_path = destination / "discovery_diagnostic_summary.json"
    runtime_path = destination / "discovery_runtime_attempts.json"
    atomic_write_text(summary_path, summary_text)
    atomic_write_text(runtime_path, runtime_text)
    output_hashes = {
        summary_path.name: hashlib.sha256(summary_text.encode("utf-8")).hexdigest(),
        runtime_path.name: hashlib.sha256(runtime_text.encode("utf-8")).hexdigest(),
    }
    manifest = {
        "schema_version": 1,
        "status": diagnostics.scientific_summary["status"],
        "code_commit": code_commit,
        "discovery_config_sha256": diagnostics.scientific_summary["discovery_config_sha256"],
        "outputs": output_hashes,
        "candidate_outputs_written": False,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    manifest_path = destination / "diagnostic_manifest.json"
    atomic_write_text(manifest_path, manifest_text)
    return {
        **output_hashes,
        manifest_path.name: hashlib.sha256(manifest_text.encode("utf-8")).hexdigest(),
    }


def _inspect_checkpoints(
    config: DiscoveryConfig, checkpoint_root: Path
) -> tuple[tuple[QueryCheckpointDiagnostic, ...], list[str]]:
    expected_files = {f"{query.query_id}.json" for query in config.queries}
    actual_files = (
        {path.name for path in checkpoint_root.iterdir() if path.is_file()}
        if checkpoint_root.is_dir()
        else set()
    )
    unexpected = sorted(actual_files - expected_files)
    store = DiscoveryCheckpointStore(checkpoint_root, config.sha256)
    rows = tuple(_inspect_checkpoint(query, store) for query in config.queries)
    return rows, unexpected


def _inspect_checkpoint(
    query: QueryDefinition, store: DiscoveryCheckpointStore
) -> QueryCheckpointDiagnostic:
    path = store.root / f"{query.query_id}.json"
    if not path.is_file():
        return QueryCheckpointDiagnostic(
            query.query_id, query.channel, "MISSING", "CHECKPOINT_MISSING", None, None, None
        )
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return _invalid_checkpoint(query, "CHECKPOINT_INVALID_JSON")
    if not isinstance(loaded, dict) or set(loaded) != _CHECKPOINT_FIELDS:
        return _invalid_checkpoint(query, "CHECKPOINT_INVALID_SCHEMA")
    if loaded.get("schema_version") != 2:
        return _invalid_checkpoint(query, "CHECKPOINT_INVALID_SCHEMA")
    if loaded.get("config_sha256") != store.config_sha256:
        return _invalid_checkpoint(query, "CHECKPOINT_CONFIG_HASH_MISMATCH")
    if loaded.get("query_id") != query.query_id:
        return _invalid_checkpoint(query, "CHECKPOINT_QUERY_ID_MISMATCH")
    try:
        retrieval = store.load(query)
    except RuntimeError as error:
        reason = (
            "CHECKPOINT_SOURCE_DRIFT"
            if "drift" in str(error).lower()
            else "CHECKPOINT_CONTENT_INVALID"
        )
        return _invalid_checkpoint(query, reason)
    except (KeyError, TypeError, ValueError):
        return _invalid_checkpoint(query, "CHECKPOINT_CONTENT_INVALID")
    if retrieval is None or not _valid_retrieval(query, retrieval):
        return _invalid_checkpoint(query, "CHECKPOINT_CONTENT_INVALID")
    return QueryCheckpointDiagnostic(
        query.query_id,
        query.channel,
        "VALID",
        None,
        len(retrieval.memberships),
        len(retrieval.start_boundaries),
        retrieval.drift.stable,
    )


def _valid_retrieval(query: QueryDefinition, retrieval: QueryRetrieval) -> bool:
    if not retrieval.complete or retrieval.query_id != query.query_id:
        return False
    membership_keys = [row.membership_key for row in retrieval.memberships]
    if len(membership_keys) != len(set(membership_keys)):
        return False
    partition_ids = [row.partition_id for row in retrieval.start_boundaries]
    if len(partition_ids) != len(set(partition_ids)):
        return False
    allowed_partitions = set(partition_ids)
    return all(
        row.query_id == query.query_id
        and row.channel == query.channel
        and row.partition_id in allowed_partitions
        for row in retrieval.memberships
    )


def _invalid_checkpoint(query: QueryDefinition, reason_code: str) -> QueryCheckpointDiagnostic:
    return QueryCheckpointDiagnostic(
        query.query_id, query.channel, "INVALID", reason_code, None, None, None
    )


def _incomplete_families(
    config: DiscoveryConfig, rows: Sequence[QueryCheckpointDiagnostic]
) -> list[dict[str, Any]]:
    status_by_id = {row.query_id: row.status for row in rows}
    by_channel: dict[str, list[str]] = defaultdict(list)
    for query in config.queries:
        if status_by_id[query.query_id] != "VALID":
            by_channel[query.channel].append(query.query_id)
    return [
        {
            "channel": channel,
            "incomplete_query_ids": query_ids,
            "incomplete_query_count": len(query_ids),
        }
        for channel, query_ids in sorted(by_channel.items())
    ]


def _inspect_requests(
    config: DiscoveryConfig, cache_root: Path
) -> tuple[tuple[RuntimeAttempt, ...], dict[str, Any], dict[str, Any]]:
    request_root = cache_root / "requests"
    raw_root = cache_root / "raw"
    manifest_paths = (
        sorted(path for path in request_root.iterdir() if path.is_file())
        if request_root.is_dir()
        else []
    )
    body_paths = (
        sorted(path for path in raw_root.iterdir() if path.is_file()) if raw_root.is_dir() else []
    )
    attempts = [_inspect_manifest(path, raw_root, config) for path in manifest_paths]
    attempts = _assign_attempt_ordinals(attempts)
    referenced_bodies = {
        f"{attempt.record_id}.body" for attempt in attempts if attempt.manifest_state == "VALID"
    }
    orphan_bodies = sorted(path.name for path in body_paths if path.name not in referenced_bodies)
    valid = [attempt for attempt in attempts if attempt.manifest_state == "VALID"]
    status_counts = Counter(
        str(attempt.status_code) for attempt in valid if attempt.status_code is not None
    )
    reason_counts = Counter(
        attempt.reason_code for attempt in attempts if attempt.reason_code is not None
    )
    summary = {
        "manifest_file_count": len(manifest_paths),
        "valid_manifest_count": len(valid),
        "invalid_manifest_count": len(attempts) - len(valid),
        "body_file_count": len(body_paths),
        "missing_body_count": sum(attempt.body_state == "MISSING" for attempt in valid),
        "orphan_body_count": len(orphan_bodies),
        "body_hash_mismatch_count": sum(attempt.body_state == "HASH_MISMATCH" for attempt in valid),
        "logical_request_count": len(
            {attempt.logical_request_id for attempt in valid if attempt.logical_request_id}
        ),
        "duplicate_attempt_count": sum((attempt.attempt_ordinal or 1) > 1 for attempt in valid),
        "retry_signal_count": sum(attempt.retry_signal is True for attempt in valid),
        "incomplete_results_true_count": sum(
            attempt.incomplete_results is True for attempt in valid
        ),
        "over_result_cap_response_count": sum(attempt.over_result_cap is True for attempt in valid),
        "unmatched_query_request_count": sum(attempt.query_id is None for attempt in valid),
        "status_counts": dict(sorted(status_counts.items())),
        "request_reason_counts": dict(sorted(reason_counts.items())),
    }
    runtime = {
        "orphan_body_files": orphan_bodies,
        "runtime_timestamps_are_non_scientific": True,
    }
    return tuple(attempts), summary, runtime


def _inspect_manifest(path: Path, raw_root: Path, config: DiscoveryConfig) -> RuntimeAttempt:
    invalid = _invalid_attempt(path, "REQUEST_MANIFEST_INVALID")
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return invalid
    if not isinstance(loaded, dict) or loaded.get("schema_version") != 2:
        return invalid
    record_id = loaded.get("record_id")
    parameters = loaded.get("request_parameters")
    response = loaded.get("response")
    if (
        not isinstance(record_id, str)
        or len(record_id) != 64
        or path.stem != record_id
        or not isinstance(parameters, dict)
        or not isinstance(response, dict)
    ):
        return invalid
    request_headers = loaded.get("request_headers")
    if isinstance(request_headers, Mapping) and any(
        str(key).lower() in {"authorization", "cookie"} for key in request_headers
    ):
        return _invalid_attempt(path, "REQUEST_MANIFEST_CONTAINS_CREDENTIAL")
    query_text = parameters.get("q")
    page = parameters.get("page")
    per_page = parameters.get("per_page")
    status_code = loaded.get("status_code")
    if (
        not isinstance(query_text, str)
        or not isinstance(page, int)
        or isinstance(page, bool)
        or page < 1
        or not isinstance(per_page, int)
        or isinstance(per_page, bool)
        or per_page < 1
        or not isinstance(status_code, int)
        or isinstance(status_code, bool)
    ):
        return invalid
    query_id, partition_id = _match_query(query_text, config)
    logical_payload = {
        "method": loaded.get("method"),
        "url": loaded.get("url"),
        "query_id": query_id,
        "partition_id": partition_id,
        "query_fingerprint": hashlib.sha256(query_text.encode("utf-8")).hexdigest(),
        "page": page,
        "per_page": per_page,
    }
    logical_id = hashlib.sha256(canonical_json(logical_payload).encode("utf-8")).hexdigest()
    body_state, incomplete, over_cap = _inspect_body(
        raw_root / f"{record_id}.body",
        loaded.get("body_sha256"),
        config.result_cap,
    )
    retry_signal = status_code in _RETRYABLE_STATUSES or (
        status_code == 403
        and (response.get("retry_after") is not None or response.get("rate_limit_remaining") == "0")
    )
    reason_code = None
    if query_id is None:
        reason_code = "REQUEST_QUERY_UNMATCHED"
    elif body_state != "VERIFIED":
        reason_code = f"REQUEST_BODY_{body_state}"
    return RuntimeAttempt(
        manifest_file=path.name,
        record_id=record_id,
        query_id=query_id,
        partition_id=partition_id,
        page=page,
        status_code=status_code,
        logical_request_id=logical_id,
        attempt_ordinal=None,
        incomplete_results=incomplete,
        over_result_cap=over_cap,
        retry_signal=retry_signal,
        body_state=body_state,
        manifest_state="VALID",
        reason_code=reason_code,
        started_at=_optional_string(loaded.get("started_at")),
        completed_at=_optional_string(loaded.get("completed_at")),
    )


def _inspect_body(
    path: Path, expected_hash: Any, result_cap: int
) -> tuple[str, bool | None, bool | None]:
    if not path.is_file():
        return "MISSING", None, None
    if not isinstance(expected_hash, str) or sha256_file(path) != expected_hash:
        return "HASH_MISMATCH", None, None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return "INVALID_JSON", None, None
    if not isinstance(payload, dict):
        return "INVALID_JSON", None, None
    incomplete = payload.get("incomplete_results")
    total_count = payload.get("total_count")
    return (
        "VERIFIED",
        incomplete if isinstance(incomplete, bool) else None,
        total_count > result_cap
        if isinstance(total_count, int) and not isinstance(total_count, bool)
        else None,
    )


def _match_query(query_text: str, config: DiscoveryConfig) -> tuple[str | None, str | None]:
    for query in config.queries:
        if query_text == query.query:
            return query.query_id, "unpartitioned"
        prefix = f"{query.query} size:"
        if query_text.startswith(prefix):
            bounds = query_text[len(prefix) :].split("..")
            if len(bounds) == 2 and all(bound.isdigit() for bound in bounds):
                return query.query_id, f"size:{bounds[0]}..{bounds[1]}"
    return None, None


def _assign_attempt_ordinals(attempts: Sequence[RuntimeAttempt]) -> list[RuntimeAttempt]:
    grouped: dict[str, list[RuntimeAttempt]] = defaultdict(list)
    invalid: list[RuntimeAttempt] = []
    for attempt in attempts:
        if attempt.logical_request_id is None:
            invalid.append(attempt)
        else:
            grouped[attempt.logical_request_id].append(attempt)
    result = list(invalid)
    for logical_id in sorted(grouped):
        ordered = sorted(
            grouped[logical_id],
            key=lambda row: (row.started_at or "", row.completed_at or "", row.record_id),
        )
        result.extend(
            RuntimeAttempt(**{**_attempt_row(row), "attempt_ordinal": index})
            for index, row in enumerate(ordered, start=1)
        )
    return sorted(result, key=lambda row: (row.manifest_file, row.record_id))


def _invalid_attempt(path: Path, reason_code: str) -> RuntimeAttempt:
    return RuntimeAttempt(
        path.name,
        path.stem,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        "UNKNOWN",
        "INVALID",
        reason_code,
        None,
        None,
    )


def _attempt_row(row: RuntimeAttempt) -> dict[str, Any]:
    return {
        "manifest_file": row.manifest_file,
        "record_id": row.record_id,
        "query_id": row.query_id,
        "partition_id": row.partition_id,
        "page": row.page,
        "status_code": row.status_code,
        "logical_request_id": row.logical_request_id,
        "attempt_ordinal": row.attempt_ordinal,
        "incomplete_results": row.incomplete_results,
        "over_result_cap": row.over_result_cap,
        "retry_signal": row.retry_signal,
        "body_state": row.body_state,
        "manifest_state": row.manifest_state,
        "reason_code": row.reason_code,
        "started_at": row.started_at,
        "completed_at": row.completed_at,
    }


def _optional_string(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _assert_scientific_summary_safe(value: Mapping[str, Any]) -> None:
    serialized = canonical_json(value).lower()
    prohibited = (
        "started_at",
        "completed_at",
        "retrieved_at",
        "authorization",
        "bearer ",
        "repository_full_name",
        "request_parameters",
        "raw_response",
    )
    if any(field in serialized for field in prohibited):
        raise DiscoveryDiagnosticError("scientific diagnostic summary contains prohibited detail")
