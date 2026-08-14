"""Strict schema-v4 discovery-run authentication and safe diagnostics."""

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
    workflow_path_in_scope,
)
from sbomtrail.revision.evidence_ledger import canonical_json
from sbomtrail.revision.github_discovery import (
    DISCOVERY_SOURCE_PATHS,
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
_V4_SELECTED_ROLES: Final = frozenset({"START_PROBE", "START_LEAF", "END_LEAF"})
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
    """Authenticate and semantically replay one terminal schema-v4 run."""
    if not SAFE_DISCOVERY_ID.fullmatch(run_id):
        raise DiscoveryDiagnosticError("UNSAFE_RUN_ID")
    cache = _root_directory(cache_root)
    run_root = _contained(cache, Path("runs") / run_id, expected="directory")
    manifest_path = _contained(run_root, Path("run_manifest.json"), expected="file")
    manifest_bytes = manifest_path.read_bytes()
    manifest = _json_mapping(manifest_bytes, "RUN_MANIFEST_INVALID")
    required = {
        "schema_version",
        "status",
        "run_id",
        "run_identity_sha256",
        "config_sha256",
        "source_tree_sha256",
        "ordered_query_ids",
        "checkpoint_paths",
        "checkpoint_sha256",
        "attempt_inventory",
        "receipt_inventory",
        "invocation_inventory",
        "wal_inventory",
        "staging_inventory",
        "quarantine_inventory",
    }
    if set(manifest) != required or manifest.get("schema_version") != 4:
        raise DiscoveryDiagnosticError("RUN_MANIFEST_SCHEMA_INVALID")
    if manifest.get("status") != "STATIC_SEARCH_COMPLETE":
        raise DiscoveryDiagnosticError("RUN_NOT_COMPLETE")
    identity = _load_v4_identity(run_root, config, run_id)
    if any(
        manifest.get(key) != value
        for key, value in {
            "run_id": run_id,
            "run_identity_sha256": identity.identity_sha256,
            "config_sha256": config.sha256,
            "source_tree_sha256": identity.source_tree_sha256,
        }.items()
    ):
        raise DiscoveryDiagnosticError("RUN_IDENTITY_MISMATCH")
    expected_ids = [query.query_id for query in config.queries]
    paths = manifest.get("checkpoint_paths")
    hashes = manifest.get("checkpoint_sha256")
    if (
        manifest.get("ordered_query_ids") != expected_ids
        or not isinstance(paths, dict)
        or not isinstance(hashes, dict)
        or set(paths) != set(expected_ids)
        or set(hashes) != set(expected_ids)
    ):
        raise DiscoveryDiagnosticError("RUN_QUERY_INVENTORY_MISMATCH")
    _validate_v4_inventory(run_root, manifest, identity, config)
    queries: list[QueryRetrieval] = []
    for definition in config.queries:
        checkpoint_path = _contained(
            run_root, Path(str(paths[definition.query_id])), expected="file"
        )
        expected_hash = _digest(hashes.get(definition.query_id), _SHA256, "CHECKPOINT_HASH_INVALID")
        if sha256_file(checkpoint_path) != expected_hash:
            raise DiscoveryDiagnosticError("CHECKPOINT_HASH_MISMATCH")
        queries.append(
            validate_query_checkpoint(
                config=config,
                identity=identity,
                query=definition,
                run_root=run_root,
                terminal_path=checkpoint_path,
            )
        )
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


def validate_v4_pre_finalization(
    *,
    config: DiscoveryConfig,
    identity: DiscoveryRunIdentity,
    run_root: Path,
    prospective_manifest: Mapping[str, Any],
    expected_queries: Sequence[QueryRetrieval],
) -> None:
    """Run the same inventory and checkpoint replay before terminal publication."""
    _validate_v4_inventory(run_root, prospective_manifest, identity, config)
    paths = prospective_manifest.get("checkpoint_paths")
    hashes = prospective_manifest.get("checkpoint_sha256")
    if not isinstance(paths, dict) or not isinstance(hashes, dict):
        raise DiscoveryDiagnosticError("RUN_QUERY_INVENTORY_MISMATCH")
    replayed: list[QueryRetrieval] = []
    for definition in config.queries:
        path = _contained(run_root, Path(str(paths.get(definition.query_id))), expected="file")
        if sha256_file(path) != hashes.get(definition.query_id):
            raise DiscoveryDiagnosticError("CHECKPOINT_HASH_MISMATCH")
        replayed.append(
            validate_query_checkpoint(
                config=config,
                identity=identity,
                query=definition,
                run_root=run_root,
                terminal_path=path,
            )
        )
    if tuple(replayed) != tuple(expected_queries):
        raise DiscoveryDiagnosticError("PRE_FINALIZATION_REPLAY_MISMATCH")


def _load_v4_identity(run_root: Path, config: DiscoveryConfig, run_id: str) -> DiscoveryRunIdentity:
    payload = _json_mapping(
        _contained(run_root, Path("run_identity.json"), expected="file").read_bytes(),
        "RUN_IDENTITY_INVALID",
    )
    if set(payload) != {
        "schema_version",
        "run_id",
        "run_identity_sha256",
        "config_sha256",
        "ordered_query_ids",
        "source_manifest",
        "source_tree_sha256",
    }:
        raise DiscoveryDiagnosticError("RUN_IDENTITY_SCHEMA_INVALID")
    source_rows = payload.get("source_manifest")
    if not isinstance(source_rows, list) or not source_rows:
        raise DiscoveryDiagnosticError("SOURCE_MANIFEST_INVALID")
    try:
        source_manifest = tuple(
            (str(row["path"]), _digest(row["sha256"], _SHA256, "SOURCE_HASH_INVALID"))
            for row in source_rows
        )
    except (KeyError, TypeError) as error:
        raise DiscoveryDiagnosticError("SOURCE_MANIFEST_INVALID") from error
    if len({row[0] for row in source_manifest}) != len(source_manifest):
        raise DiscoveryDiagnosticError("SOURCE_MANIFEST_DUPLICATED")
    if tuple(path for path, _ in source_manifest) != DISCOVERY_SOURCE_PATHS:
        raise DiscoveryDiagnosticError("SOURCE_MANIFEST_CLOSURE_MISMATCH")
    aggregate = hashlib.sha256(
        (
            canonical_json([{"path": path, "sha256": digest} for path, digest in source_manifest])
            + "\n"
        ).encode()
    ).hexdigest()
    identity = DiscoveryRunIdentity(
        run_id,
        config.sha256,
        tuple(query.query_id for query in config.queries),
        source_manifest,
        aggregate,
    )
    if any(
        payload.get(key) != value
        for key, value in {
            "schema_version": 4,
            "run_id": run_id,
            "run_identity_sha256": identity.identity_sha256,
            "config_sha256": config.sha256,
            "ordered_query_ids": list(identity.ordered_query_ids),
            "source_tree_sha256": aggregate,
        }.items()
    ):
        raise DiscoveryDiagnosticError("RUN_IDENTITY_MISMATCH")
    config_rows = [row for row in source_manifest if row[0].endswith("discovery_queries.yaml")]
    if config_rows != [("configs/revision_v1/discovery_queries.yaml", config.sha256)]:
        raise DiscoveryDiagnosticError("SOURCE_CONFIG_HASH_MISMATCH")
    return identity


def _actual_file_inventory(
    run_root: Path, relative_root: str, allowed_names: set[str] | None
) -> list[dict[str, str]]:
    root = _contained(run_root, Path(relative_root), expected="directory")
    rows: list[dict[str, str]] = []
    if relative_root == "attempts":
        for directory in root.iterdir():
            if (
                directory.is_symlink()
                or not directory.is_dir()
                or not SAFE_DISCOVERY_ID.fullmatch(directory.name)
                or {path.name for path in directory.iterdir()} != {"manifest.json", "terminal.json"}
            ):
                raise DiscoveryDiagnosticError("ATTEMPT_DIRECTORY_INVALID")
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or (
            path.is_file() and allowed_names and path.name not in allowed_names
        ):
            raise DiscoveryDiagnosticError("RUN_DIRECTORY_ENTRY_INVALID")
        if path.is_file():
            rows.append(
                {
                    "path": path.relative_to(run_root).as_posix(),
                    "sha256": sha256_file(path),
                }
            )
    return rows


def _actual_receipt_inventory(run_root: Path) -> list[dict[str, str]]:
    root = _contained(run_root, Path("receipts"), expected="directory")
    rows: list[dict[str, str]] = []
    for directory in sorted(root.iterdir()):
        if (
            directory.is_symlink()
            or not directory.is_dir()
            or not _SHA256.fullmatch(directory.name)
        ):
            raise DiscoveryDiagnosticError("RUN_DIRECTORY_ENTRY_INVALID")
        if {path.name for path in directory.iterdir()} != {"manifest.json", "body"}:
            raise DiscoveryDiagnosticError("RECEIPT_PAIR_INCOMPLETE")
        manifest = _contained(directory, Path("manifest.json"), expected="file")
        body = _contained(directory, Path("body"), expected="file")
        rows.append(
            {
                "record_id": directory.name,
                "manifest_sha256": sha256_file(manifest),
                "body_sha256": sha256_file(body),
            }
        )
    return rows


def _actual_optional_file_inventory(run_root: Path, relative_root: str) -> list[dict[str, str]]:
    root = run_root / relative_root
    if not root.exists():
        return []
    return _actual_file_inventory(run_root, relative_root, None)


def _validate_wal(
    run_root: Path,
    inventory: Sequence[Mapping[str, str]],
    identity: DiscoveryRunIdentity,
    receipt_ids: set[str],
) -> None:
    grouped: dict[tuple[str, str], dict[str, Mapping[str, Any]]] = defaultdict(dict)
    for row in inventory:
        path = run_root / row["path"]
        relative = path.relative_to(run_root / "wal")
        if len(relative.parts) != 3:
            raise DiscoveryDiagnosticError("WAL_PATH_INVALID")
        attempt_id, event_id, name = relative.parts
        if not SAFE_DISCOVERY_ID.fullmatch(attempt_id) or not _SHA256.fullmatch(event_id):
            raise DiscoveryDiagnosticError("WAL_PATH_INVALID")
        payload = _json_mapping(path.read_bytes(), "WAL_RECORD_INVALID")
        grouped[(attempt_id, event_id)][name] = payload
    published_receipts: set[str] = set()
    for (attempt_id, event_id), records in grouped.items():
        if set(records) != {"pre_request.json", "terminal.json"}:
            raise DiscoveryDiagnosticError("WAL_EVENT_INCOMPLETE")
        pre = records["pre_request.json"]
        terminal = records["terminal.json"]
        expected_pre_fields = {
            "schema_version",
            "attempt_id",
            "run_identity_sha256",
            "query_id",
            "partition_id",
            "role",
            "page",
            "semantic_attempt",
            "transport_attempt",
            "method",
            "url",
            "request_parameters",
        }
        if (
            set(pre) != expected_pre_fields
            or pre.get("schema_version") != 4
            or pre.get("attempt_id") != attempt_id
            or pre.get("run_identity_sha256") != identity.identity_sha256
            or hashlib.sha256((canonical_json(dict(pre)) + "\n").encode()).hexdigest() != event_id
        ):
            raise DiscoveryDiagnosticError("WAL_PRE_REQUEST_INVALID")
        if (
            set(terminal) != {"schema_version", "attempt_id", "event_id", "status", "record_id"}
            or terminal.get("schema_version") != 4
            or terminal.get("attempt_id") != attempt_id
            or terminal.get("event_id") != event_id
            or terminal.get("status")
            not in {"RESPONSE_PUBLISHED", "TRANSPORT_ERROR", "RECOVERED_INTERRUPTED"}
        ):
            raise DiscoveryDiagnosticError("WAL_TERMINAL_INVALID")
        record_id = terminal.get("record_id")
        if terminal.get("status") == "RESPONSE_PUBLISHED":
            if not isinstance(record_id, str) or not _SHA256.fullmatch(record_id):
                raise DiscoveryDiagnosticError("WAL_TERMINAL_INVALID")
            receipt = _json_mapping(
                (
                    _contained(
                        run_root,
                        Path("receipts") / record_id / "manifest.json",
                        expected="file",
                    )
                ).read_bytes(),
                "RECEIPT_MANIFEST_INVALID",
            )
            if receipt.get("wal_event_id") != event_id:
                raise DiscoveryDiagnosticError("WAL_RECEIPT_BINDING_MISMATCH")
            if record_id in published_receipts:
                raise DiscoveryDiagnosticError("WAL_RECEIPT_DUPLICATED")
            published_receipts.add(record_id)
        elif record_id is not None:
            raise DiscoveryDiagnosticError("WAL_TERMINAL_INVALID")
    if published_receipts != receipt_ids:
        raise DiscoveryDiagnosticError("WAL_RECEIPT_INVENTORY_MISMATCH")


def _validate_v4_inventory(
    run_root: Path,
    manifest: Mapping[str, Any],
    identity: DiscoveryRunIdentity,
    config: DiscoveryConfig,
) -> None:
    actual_attempts = _actual_file_inventory(
        run_root, "attempts", {"manifest.json", "terminal.json"}
    )
    actual_receipts = _actual_receipt_inventory(run_root)
    actual_invocations = _actual_file_inventory(run_root, "invocations", None)
    actual_wal = _actual_file_inventory(run_root, "wal", {"pre_request.json", "terminal.json"})
    actual_staging = _actual_optional_file_inventory(run_root, "staging")
    actual_quarantine = _actual_optional_file_inventory(run_root, "quarantine")
    if manifest.get("attempt_inventory") != actual_attempts:
        raise DiscoveryDiagnosticError("RUN_ATTEMPT_INVENTORY_MISMATCH")
    expected_receipts = manifest.get("receipt_inventory")
    if expected_receipts != actual_receipts:
        if isinstance(expected_receipts, list):
            expected_by_id = {
                row.get("record_id"): row for row in expected_receipts if isinstance(row, dict)
            }
            actual_by_id = {row["record_id"]: row for row in actual_receipts}
            if set(expected_by_id) == set(actual_by_id) and any(
                expected_by_id[key].get("body_sha256") != actual_by_id[key]["body_sha256"]
                for key in actual_by_id
            ):
                raise DiscoveryDiagnosticError("RECEIPT_BODY_HASH_MISMATCH")
        raise DiscoveryDiagnosticError("RUN_RECEIPT_INVENTORY_MISMATCH")
    if manifest.get("invocation_inventory") != actual_invocations or not actual_invocations:
        raise DiscoveryDiagnosticError("RUN_INVOCATION_INVENTORY_MISMATCH")
    if manifest.get("wal_inventory") != actual_wal:
        raise DiscoveryDiagnosticError("RUN_WAL_INVENTORY_MISMATCH")
    if manifest.get("staging_inventory") != actual_staging or actual_staging:
        raise DiscoveryDiagnosticError("RUN_STAGING_INVENTORY_MISMATCH")
    if manifest.get("quarantine_inventory") != actual_quarantine:
        raise DiscoveryDiagnosticError("RUN_QUARANTINE_INVENTORY_MISMATCH")
    _validate_wal(
        run_root,
        actual_wal,
        identity,
        {row["record_id"] for row in actual_receipts},
    )
    for row in actual_invocations:
        invocation = _json_mapping(
            (run_root / row["path"]).read_bytes(), "INVOCATION_RECORD_INVALID"
        )
        if (
            set(invocation)
            != {
                "schema_version",
                "run_identity_sha256",
                "code_commit",
                "dependency_lock_sha256",
                "api_version",
                "python_version",
                "operating_environment",
            }
            or invocation.get("schema_version") != 4
            or invocation.get("run_identity_sha256") != identity.identity_sha256
            or invocation.get("api_version") != config.github_api_version
            or not _SHA1.fullmatch(str(invocation.get("code_commit")))
            or not _SHA256.fullmatch(str(invocation.get("dependency_lock_sha256")))
            or not all(
                isinstance(invocation.get(key), str) and invocation.get(key)
                for key in ("api_version", "python_version", "operating_environment")
            )
        ):
            raise DiscoveryDiagnosticError("INVOCATION_RECORD_INVALID")
    attempts: dict[str, str] = {}
    terminals: dict[str, Mapping[str, Any]] = {}
    for row in actual_attempts:
        path = run_root / row["path"]
        payload = _json_mapping(path.read_bytes(), "ATTEMPT_RECORD_INVALID")
        attempt_id = payload.get("attempt_id")
        if (
            not isinstance(attempt_id, str)
            or not SAFE_DISCOVERY_ID.fullmatch(attempt_id)
            or attempt_id != path.parent.name
            or payload.get("run_identity_sha256") != identity.identity_sha256
        ):
            raise DiscoveryDiagnosticError("ATTEMPT_IDENTITY_MISMATCH")
        if path.name == "manifest.json":
            if (
                set(payload)
                != {
                    "schema_version",
                    "attempt_id",
                    "run_identity_sha256",
                    "query_id",
                }
                or payload.get("schema_version") != 4
                or payload.get("query_id") not in identity.ordered_query_ids
                or attempt_id in attempts
            ):
                raise DiscoveryDiagnosticError("ATTEMPT_MANIFEST_SCHEMA_INVALID")
            attempts[attempt_id] = str(payload.get("query_id"))
        elif attempt_id not in attempts:
            raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_WITHOUT_MANIFEST")
        else:
            if (
                set(payload)
                != {
                    "schema_version",
                    "attempt_id",
                    "run_identity_sha256",
                    "query_id",
                    "status",
                    "checkpoint",
                    "failures",
                }
                or payload.get("schema_version") != 4
            ):
                raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_SCHEMA_INVALID")
            terminals[attempt_id] = payload
    if set(attempts) != set(terminals):
        raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_MISSING")
    if any(
        payload.get("status") not in {"ACCEPTED", "INCOMPLETE_DIAGNOSTIC", "INTERRUPTED"}
        or payload.get("query_id") != attempts[attempt_id]
        for attempt_id, payload in terminals.items()
    ):
        raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_INVALID")
    for terminal in terminals.values():
        status = terminal.get("status")
        checkpoint = terminal.get("checkpoint")
        failures = terminal.get("failures")
        if status == "ACCEPTED":
            if not isinstance(checkpoint, dict) or failures != []:
                raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_CONTRADICTION")
        elif checkpoint is not None or not isinstance(failures, list) or not failures:
            raise DiscoveryDiagnosticError("ATTEMPT_TERMINAL_CONTRADICTION")
    accepted_counts = Counter(
        str(payload.get("query_id"))
        for payload in terminals.values()
        if payload.get("status") == "ACCEPTED"
    )
    if accepted_counts != Counter(identity.ordered_query_ids):
        raise DiscoveryDiagnosticError("ACCEPTED_ATTEMPT_INVENTORY_INVALID")
    for row in actual_receipts:
        receipt_root = run_root / "receipts" / row["record_id"]
        payload = _json_mapping(
            (receipt_root / "manifest.json").read_bytes(), "RECEIPT_MANIFEST_INVALID"
        )
        body_bytes = (receipt_root / "body").read_bytes()
        receipt_role = payload.get("role")
        scientific_role = payload.get("scientific_role")
        if (
            payload.get("schema_version") != 4
            or payload.get("record_id") != row["record_id"]
            or payload.get("body_sha256") != row["body_sha256"]
            or payload.get("run_identity_sha256") != identity.identity_sha256
            or payload.get("attempt_id") not in attempts
            or attempts[payload["attempt_id"]] != payload.get("query_id")
            or scientific_role not in _V4_SELECTED_ROLES
            or receipt_role
            not in _V4_SELECTED_ROLES
            | {
                "TRANSPORT_RETRY",
                "TRANSPORT_FAILURE_DIAGNOSTIC",
                "SEMANTIC_RETRY_REJECTED",
            }
        ):
            raise DiscoveryDiagnosticError("RECEIPT_IDENTITY_MISMATCH")
        terminal = terminals[str(payload["attempt_id"])]
        if receipt_role == "TRANSPORT_FAILURE_DIAGNOSTIC":
            if (
                terminal.get("status") != "INCOMPLETE_DIAGNOSTIC"
                or payload.get("status_code") == 200
                or _retryable_manifest(payload)
            ):
                raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_DIAGNOSTIC_INVALID")
            continue
        body = _json_mapping(body_bytes, "RECEIPT_BODY_INVALID")
        if receipt_role == "TRANSPORT_RETRY" and not _retryable_manifest(payload):
            raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_RETRY_INVALID")
        if receipt_role == "SEMANTIC_RETRY_REJECTED" and (
            payload.get("status_code") != 200 or body.get("incomplete_results") is not True
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_RETRY_INVALID")
        if receipt_role in _V4_SELECTED_ROLES and (
            receipt_role != scientific_role
            or payload.get("status_code") != 200
            or body.get("incomplete_results") is not False
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_INVALID")


def validate_query_checkpoint(
    *,
    config: DiscoveryConfig,
    identity: DiscoveryRunIdentity,
    query: Any,
    run_root: Path,
    terminal_path: Path,
) -> QueryRetrieval:
    """Shared strict checkpoint replay used by resume and final authorization."""
    if config.sha256 != identity.config_sha256:
        raise DiscoveryDiagnosticError("CHECKPOINT_CONFIG_MISMATCH")
    terminal = _json_mapping(terminal_path.read_bytes(), "ATTEMPT_TERMINAL_INVALID")
    if (
        terminal.get("schema_version") != 4
        or terminal.get("status") != "ACCEPTED"
        or terminal.get("query_id") != query.query_id
        or terminal.get("run_identity_sha256") != identity.identity_sha256
        or terminal.get("failures") != []
    ):
        raise DiscoveryDiagnosticError("CHECKPOINT_TERMINAL_INVALID")
    checkpoint = terminal.get("checkpoint")
    if not isinstance(checkpoint, dict) or checkpoint.get("query_id") != query.query_id:
        raise DiscoveryDiagnosticError("CHECKPOINT_SCHEMA_INVALID")
    try:
        lineage = tuple(ReceiptLink(**row) for row in checkpoint["receipt_lineage"])
        memberships = tuple(RecallMembership(**row) for row in checkpoint["memberships"])
        start = _boundaries(checkpoint["start_boundaries"])
        end = _boundaries(checkpoint["end_boundaries"])
    except (KeyError, TypeError, ValueError) as error:
        raise DiscoveryDiagnosticError("CHECKPOINT_CONTENT_INVALID") from error
    attempt_id = terminal.get("attempt_id")
    if not lineage or any(
        row.attempt_id != attempt_id
        or row.run_identity_sha256 != identity.identity_sha256
        or row.query_id != query.query_id
        or row.page != 1
        or row.role
        not in _V4_SELECTED_ROLES | {"TRANSPORT_RETRY", "SEMANTIC_RETRY_REJECTED"}
        or row.scientific_role not in _V4_SELECTED_ROLES
        or row.phase not in {"start", "end"}
        or (row.phase == "end") != (row.scientific_role == "END_LEAF")
        for row in lineage
    ):
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_LINEAGE_INVALID")
    owned_receipts: set[str] = set()
    receipt_root = _contained(run_root, Path("receipts"), expected="directory")
    for directory in receipt_root.iterdir():
        if not directory.is_dir() or directory.is_symlink():
            raise DiscoveryDiagnosticError("RUN_DIRECTORY_ENTRY_INVALID")
        manifest = _json_mapping(
            _contained(directory, Path("manifest.json"), expected="file").read_bytes(),
            "RECEIPT_MANIFEST_INVALID",
        )
        if manifest.get("attempt_id") == attempt_id:
            owned_receipts.add(directory.name)
    lineage_receipts = {row.record_id for row in lineage}
    if owned_receipts != lineage_receipts:
        raise DiscoveryDiagnosticError("ACCEPTED_ATTEMPT_RECEIPT_SET_MISMATCH")
    replay_start, replay_end, replay_memberships = _replay_v4_lineage(
        lineage, query, config, run_root
    )
    if start != replay_start or end != replay_end:
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_BOUNDARY_MISMATCH")
    if tuple(sorted(memberships)) != replay_memberships:
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_MEMBERSHIP_MISMATCH")
    drift = compare_search_boundaries(start, end)
    if not drift.stable:
        raise DiscoveryDiagnosticError("CHECKPOINT_BOUNDARY_INCOMPLETE")
    return QueryRetrieval(
        query.query_id, tuple(sorted(memberships)), start, end, drift, (), lineage
    )


def validate_query_evidence_before_acceptance(
    *,
    config: DiscoveryConfig,
    identity: DiscoveryRunIdentity,
    definition: Any,
    run_root: Path,
    attempt_id: str,
    candidate: QueryRetrieval,
) -> None:
    """Replay exact candidate evidence before publishing an ACCEPTED terminal."""
    if not candidate.complete or candidate.query_id != definition.query_id:
        raise DiscoveryDiagnosticError("PRE_ACCEPTANCE_QUERY_INCOMPLETE")
    if not candidate.receipt_lineage or any(
        row.attempt_id != attempt_id or row.run_identity_sha256 != identity.identity_sha256
        for row in candidate.receipt_lineage
    ):
        raise DiscoveryDiagnosticError("PRE_ACCEPTANCE_RECEIPT_BINDING_INVALID")
    replay_start, replay_end, replay_memberships = _replay_v4_lineage(
        candidate.receipt_lineage, definition, config, run_root
    )
    if (
        candidate.start_boundaries != replay_start
        or candidate.end_boundaries != replay_end
        or candidate.memberships != replay_memberships
    ):
        raise DiscoveryDiagnosticError("PRE_ACCEPTANCE_REPLAY_MISMATCH")
    receipt_root = _contained(run_root, Path("receipts"), expected="directory")
    owned = set()
    for directory in receipt_root.iterdir():
        manifest = _json_mapping(
            _contained(directory, Path("manifest.json"), expected="file").read_bytes(),
            "RECEIPT_MANIFEST_INVALID",
        )
        if manifest.get("attempt_id") == attempt_id:
            owned.add(directory.name)
    if owned != {row.record_id for row in candidate.receipt_lineage}:
        raise DiscoveryDiagnosticError("ACCEPTED_ATTEMPT_RECEIPT_SET_MISMATCH")


def _replay_v4_lineage(
    lineage: Sequence[ReceiptLink], query: Any, config: DiscoveryConfig, run_root: Path
) -> tuple[
    tuple[SearchBoundarySnapshot, ...],
    tuple[SearchBoundarySnapshot, ...],
    tuple[RecallMembership, ...],
]:
    if len({row.record_id for row in lineage}) != len(lineage):
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_LINEAGE_DUPLICATED")
    end_positions = [index for index, row in enumerate(lineage) if row.phase == "end"]
    start_positions = [index for index, row in enumerate(lineage) if row.phase == "start"]
    if end_positions and (not start_positions or min(end_positions) <= max(start_positions)):
        raise DiscoveryDiagnosticError("END_BEFORE_START_TREE_COMPLETE")
    grouped: dict[
        tuple[str, str, int, int],
        list[tuple[ReceiptLink, Mapping[str, Any], Mapping[str, Any]]],
    ] = defaultdict(list)
    for link in lineage:
        receipt_root = _contained(run_root, Path("receipts") / link.record_id, expected="directory")
        if {path.name for path in receipt_root.iterdir()} != {"manifest.json", "body"}:
            raise DiscoveryDiagnosticError("RECEIPT_PAIR_INCOMPLETE")
        manifest = _json_mapping(
            _contained(receipt_root, Path("manifest.json"), expected="file").read_bytes(),
            "RECEIPT_MANIFEST_INVALID",
        )
        body_path = _contained(receipt_root, Path("body"), expected="file")
        body = _json_mapping(body_path.read_bytes(), "RECEIPT_BODY_INVALID")
        if (
            manifest.get("schema_version") != 4
            or manifest.get("record_id") != link.record_id
            or _receipt_record_id(manifest) != link.record_id
            or manifest.get("body_sha256") != link.body_sha256
            or sha256_file(body_path) != link.body_sha256
            or any(
                manifest.get(key) != value
                for key, value in {
                    "attempt_id": link.attempt_id,
                    "run_identity_sha256": link.run_identity_sha256,
                    "query_id": link.query_id,
                    "partition_id": link.partition_id,
                    "role": link.role,
                    "scientific_role": link.scientific_role,
                    "page": 1,
                    "semantic_attempt": link.semantic_attempt,
                    "transport_attempt": link.transport_attempt,
                }.items()
            )
        ):
            raise DiscoveryDiagnosticError("RECEIPT_LINK_MISMATCH")
        parameters = manifest.get("request_parameters")
        headers = manifest.get("request_headers")
        if (
            not isinstance(parameters, dict)
            or parameters
            != {
                "page": 1,
                "per_page": config.per_page,
                "q": _query_for_partition(query.query, link.partition_id, query.query_id),
            }
            or manifest.get("method") != "GET"
            or manifest.get("url") != "https://api.github.com/search/code"
            or headers
            != {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": config.github_api_version,
            }
        ):
            raise DiscoveryDiagnosticError("RECEIPT_REQUEST_MISMATCH")
        grouped[
            (link.scientific_role, link.partition_id, link.page, link.semantic_attempt)
        ].append(
            (link, manifest, body)
        )

    selected: dict[tuple[str, str], Mapping[str, Any]] = {}
    semantic_groups: dict[
        tuple[str, str, int], list[tuple[int, ReceiptLink, Mapping[str, Any]]]
    ] = defaultdict(list)
    for (scientific_role, partition_id, page, semantic_attempt), rows in sorted(
        grouped.items()
    ):
        ordered = sorted(rows, key=lambda row: row[0].transport_attempt)
        if [row[0].transport_attempt for row in ordered] != list(range(len(ordered))):
            raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_ATTEMPTS_INVALID")
        for link, manifest, _ in ordered[:-1]:
            if link.role != "TRANSPORT_RETRY" or not _retryable_manifest(manifest):
                raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_RETRY_INVALID")
        final_link, final_manifest, body = ordered[-1]
        if final_link.role == "TRANSPORT_RETRY":
            raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_ATTEMPTS_INVALID")
        if final_manifest.get("status_code") != 200:
            raise DiscoveryDiagnosticError("RECEIPT_FINAL_STATUS_INVALID")
        if final_link.role == "SEMANTIC_RETRY_REJECTED":
            if body.get("incomplete_results") is not True:
                raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_RETRY_INVALID")
        elif final_link.role in _V4_SELECTED_ROLES:
            if body.get("incomplete_results") is not False:
                raise DiscoveryDiagnosticError("SELECTED_RECEIPT_INCOMPLETE")
        else:
            raise DiscoveryDiagnosticError("RECEIPT_ROLE_INVALID")
        semantic_groups[(scientific_role, partition_id, page)].append(
            (semantic_attempt, final_link, body)
        )

    for (scientific_role, partition_id, _page), semantic_rows in sorted(
        semantic_groups.items()
    ):
        semantic_ordered = sorted(semantic_rows, key=lambda row: row[0])
        semantic_numbers = [row[0] for row in semantic_ordered]
        if (
            semantic_numbers != list(range(len(semantic_numbers)))
            or len(semantic_numbers) > config.maximum_retries + 1
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_ATTEMPTS_INVALID")
        if any(
            row[1].role != "SEMANTIC_RETRY_REJECTED" for row in semantic_ordered[:-1]
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_RETRY_INVALID")
        final_link, body = semantic_ordered[-1][1], semantic_ordered[-1][2]
        if final_link.role not in _V4_SELECTED_ROLES:
            raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_INVALID")
        if final_link.role != scientific_role or final_link.scientific_role != scientific_role:
            raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_INVALID")
        selected_key = (final_link.role, partition_id)
        if selected_key in selected:
            raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_DUPLICATED")
        selected[selected_key] = body

    probes: dict[str, int] = {}
    starts: dict[str, SearchBoundarySnapshot] = {}
    ends: dict[str, SearchBoundarySnapshot] = {}
    memberships: list[RecallMembership] = []
    for (role, partition_id), body in selected.items():
        total = body.get("total_count")
        items = body.get("items")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            raise DiscoveryDiagnosticError("RECEIPT_TOTAL_COUNT_INVALID")
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise DiscoveryDiagnosticError("RECEIPT_ITEMS_INVALID")
        if any(
            isinstance(item.get("path"), str)
            and not workflow_path_in_scope(query, str(item["path"]))
            for item in items
        ):
            raise DiscoveryDiagnosticError("QUERY_SCOPE_VIOLATION")
        if role == "START_PROBE":
            probes[partition_id] = total
            continue
        keys = tuple(sorted({_item_key(item) for item in items}))
        if total > config.per_page or len(items) != total or len(keys) != total:
            raise DiscoveryDiagnosticError("RECEIPT_LEAF_COUNT_MISMATCH")
        snapshot = SearchBoundarySnapshot(partition_id, total, keys)
        if role == "START_LEAF":
            starts[partition_id] = snapshot
            memberships.extend(
                _membership(item, query.query_id, query.channel, partition_id) for item in items
            )
        else:
            ends[partition_id] = snapshot
    _validate_v4_partition_tree(query.query_id, config, probes, set(starts))
    if set(starts) != set(ends):
        raise DiscoveryDiagnosticError("CHECKPOINT_BOUNDARY_INCOMPLETE")
    membership_keys = [row.membership_key for row in memberships]
    if len(membership_keys) != len(set(membership_keys)):
        raise DiscoveryDiagnosticError("RECEIPT_DUPLICATE_MEMBERSHIP")
    return tuple(sorted(starts.values())), tuple(sorted(ends.values())), tuple(sorted(memberships))


def _validate_v4_partition_tree(
    query_id: str,
    config: DiscoveryConfig,
    probes: Mapping[str, int],
    leaves: set[str],
) -> None:
    root_id = f"{query_id}:unpartitioned"
    if root_id not in probes:
        raise DiscoveryDiagnosticError("START_PROBE_ROOT_MISSING")
    visited: set[str] = {root_id}
    if probes[root_id] <= config.per_page:
        if leaves != {root_id}:
            raise DiscoveryDiagnosticError("PARTITION_TREE_INVALID")
    else:
        stack = [(config.minimum_file_size, config.maximum_file_size)]
        expected_leaves: set[str] = set()
        while stack:
            minimum, maximum = stack.pop()
            partition_id = f"{query_id}:size-{minimum}-{maximum}"
            visited.add(partition_id)
            if partition_id not in probes:
                raise DiscoveryDiagnosticError("PARTITION_BISECTION_RECEIPT_MISSING")
            if probes[partition_id] <= config.per_page:
                expected_leaves.add(partition_id)
            elif minimum == maximum:
                raise DiscoveryDiagnosticError("CAP_COLLISION")
            else:
                midpoint = (minimum + maximum) // 2
                stack.extend(((midpoint + 1, maximum), (minimum, midpoint)))
        if leaves != expected_leaves:
            raise DiscoveryDiagnosticError("PARTITION_TREE_INVALID")
    if set(probes) != visited:
        raise DiscoveryDiagnosticError("PARTITION_TREE_EXTRA_PROBE")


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
        "schema_version": 4,
        "status": "STATIC_SEARCH_COMPLETE",
        "reason_codes": [],
        "run_id": validated.identity.run_id,
        "run_manifest_sha256": validated.run_manifest_sha256,
        "discovery_config_sha256": config.sha256,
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
        "candidate_outputs_authorized": False,
        "static_intermediate_authorized": True,
        "candidate_union_materialized": False,
        "saturation_outputs_materialized": False,
    }
    return DiscoveryRunDiagnostics(
        summary,
        {
            "schema_version": 4,
            "purpose": "NON_SCIENTIFIC_RUNTIME_DIAGNOSTICS",
            "linked_receipt_count": sum(len(query.receipt_lineage) for query in validated.queries),
        },
        validated,
    )


def write_discovery_run_diagnostics(
    *, destination: Path, diagnostics: DiscoveryRunDiagnostics, code_commit: str
) -> dict[str, str]:
    """Write deterministic credential-free diagnostic records."""
    _digest(code_commit, _SHA1, "DIAGNOSTIC_CODE_COMMIT_INVALID")
    summary_text = (
        json.dumps(diagnostics.scientific_summary, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    )
    runtime_text = (
        json.dumps(diagnostics.runtime_detail, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    )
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
        "schema_version": diagnostics.scientific_summary.get("schema_version", 2),
        "status": diagnostics.scientific_summary["status"],
        "diagnostic_code_commit": code_commit,
        "discovery_config_sha256": diagnostics.scientific_summary["discovery_config_sha256"],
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
        "code_commit": getattr(identity, "code_commit", ""),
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
    if any(row.query_id != query_id or row.channel != channel for row in memberships) or any(
        row.query_id != query_id for row in lineage
    ):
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
        attempts[(link.phase, link.partition_id, link.page, link.semantic_attempt)].append(
            (link, manifest, body)
        )

    selected: dict[tuple[str, str], list[tuple[ReceiptLink, Mapping[str, Any]]]] = defaultdict(list)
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
        if [row[0] for row in ordered_semantic] != list(range(len(ordered_semantic))):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_ATTEMPTS_INVALID")
        if len(ordered_semantic) > config.maximum_retries + 1 or (
            page > 1 and len(ordered_semantic) != 1
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_ATTEMPTS_INVALID")
        if any(row[1].role != "SEMANTIC_RETRY_REJECTED" for row in ordered_semantic[:-1]):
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
            1 if total > config.result_cap else max(1, math.ceil(total / config.per_page))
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
            memberships.extend(_membership(item, query_id, channel, partition_id) for item in items)
    membership_keys = [row.membership_key for row in memberships]
    if len(membership_keys) != len(set(membership_keys)):
        raise DiscoveryDiagnosticError("RECEIPT_DUPLICATE_MEMBERSHIP")
    diagnostic_rows = [
        snapshot
        for (phase, partition_id), snapshot in snapshots.items()
        if phase == "diagnostic" and partition_id == f"{query_id}:unpartitioned"
    ]
    dual_rows = [
        snapshot
        for (phase, partition_id), snapshot in snapshots.items()
        if phase == "start" and partition_id == f"{query_id}:unpartitioned"
    ]
    if len(diagnostic_rows) + len(dual_rows) != 1:
        raise DiscoveryDiagnosticError("RECEIPT_DIAGNOSTIC_INVALID")
    start_all = tuple(
        sorted(snapshot for (phase, _), snapshot in snapshots.items() if phase == "start")
    )
    start_leaves = tuple(row for row in start_all if row.total_count <= config.result_cap)
    end = tuple(sorted(snapshot for (phase, _), snapshot in snapshots.items() if phase == "end"))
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
        and link.role in _SELECTED_ROLES | {"TRANSPORT_RETRY", "SEMANTIC_RETRY_REJECTED"}
        and isinstance(link.scientific_role, str)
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
        and (response.get("retry_after") is not None or response.get("rate_limit_remaining") == "0")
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
