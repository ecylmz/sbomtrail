"""Auditable GitHub code-search retrieval for the frozen discovery design.

The client stores every raw response and a credential-free request manifest.
The orchestrator delegates all cap, partition, pagination, membership, and drift
decisions to :mod:`sbomtrail.revision.discovery`.  Importing this module never
performs network access.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import httpx

from .discovery import (
    SAFE_DISCOVERY_ID,
    DiscoveryConfig,
    DriftComparison,
    MembershipDiagnostics,
    PartitionAction,
    PartitionObservation,
    QueryDefinition,
    RecallMembership,
    SearchBoundarySnapshot,
    SizePartition,
    compare_search_boundaries,
    membership_diagnostics,
    partition_action,
    workflow_path_in_scope,
)

_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
_ACCEPT = "application/vnd.github+json"
_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
DISCOVERY_SOURCE_PATHS: tuple[str, ...] = (
    "configs/revision_v1/discovery_queries.yaml",
    "configs/revision_v1/generator_registry.yaml",
    "configs/revision_v1/methodology.yaml",
    "scripts/19_revision_candidate_discovery.py",
    "scripts/20_revision_discovery_outputs.py",
    "scripts/26_revision_discovery_diagnostics.py",
    "scripts/30_revision_reverse_composite.py",
    "src/sbomtrail/config.py",
    "src/sbomtrail/identity.py",
    "src/sbomtrail/io.py",
    "src/sbomtrail/revision/candidate_identity.py",
    "src/sbomtrail/revision/discovery.py",
    "src/sbomtrail/revision/discovery_outputs.py",
    "src/sbomtrail/revision/discovery_run_diagnostics.py",
    "src/sbomtrail/revision/evidence_ledger.py",
    "src/sbomtrail/revision/github_discovery.py",
    "src/sbomtrail/revision/indirect_workflow.py",
    "src/sbomtrail/revision/invocation.py",
    "src/sbomtrail/revision/repository.py",
    "src/sbomtrail/revision/repository_acquisition.py",
    "src/sbomtrail/revision/repository_retrieval.py",
    "src/sbomtrail/revision/reverse_composite.py",
    "uv.lock",
)


@dataclass(frozen=True)
class DiscoveryRunIdentity:
    """Stable schema-v4 identity; invocation commits are deliberately separate."""

    run_id: str
    config_sha256: str
    ordered_query_ids: tuple[str, ...]
    source_manifest: tuple[tuple[str, str], ...]
    source_tree_sha256: str

    @property
    def identity_sha256(self) -> str:
        return hashlib.sha256(
            _canonical_json(
                {
                    "run_id": self.run_id,
                    "config_sha256": self.config_sha256,
                    "ordered_query_ids": self.ordered_query_ids,
                    "source_manifest": [
                        {"path": path, "sha256": digest} for path, digest in self.source_manifest
                    ],
                    "source_tree_sha256": self.source_tree_sha256,
                }
            )
        ).hexdigest()


@dataclass(frozen=True)
class ReceiptLink:
    record_id: str
    body_sha256: str
    query_id: str
    partition_id: str
    page: int
    role: str
    phase: str
    semantic_attempt: int
    transport_attempt: int
    scientific_role: str = ""
    attempt_id: str = ""
    run_identity_sha256: str = ""


@dataclass(frozen=True)
class ReceiptContext:
    """Scientific coordinates bound into every schema-v4 receipt."""

    attempt_id: str
    run_identity_sha256: str
    query_id: str
    partition_id: str
    role: str
    page: int
    semantic_attempt: int


def build_discovery_run_identity(
    *, repository_root: Path, config: DiscoveryConfig, run_id: str
) -> DiscoveryRunIdentity:
    """Authenticate the clean allowlisted source bundle used by a live run."""
    if not SAFE_DISCOVERY_ID.fullmatch(run_id):
        raise RuntimeError("run_id violates the safe discovery identifier contract")
    root = repository_root.resolve()
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not _SHA1.fullmatch(code_commit):
        raise RuntimeError("discovery generating commit is not a lowercase Git SHA-1")
    subprocess.run(
        ["git", "cat-file", "-e", f"{code_commit}^{{commit}}"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    for command in (
        ["git", "diff", "--quiet", "HEAD", "--", *DISCOVERY_SOURCE_PATHS],
        ["git", "diff", "--cached", "--quiet", "HEAD", "--", *DISCOVERY_SOURCE_PATHS],
    ):
        completed = subprocess.run(command, cwd=root, check=False)
        if completed.returncode != 0:
            raise RuntimeError("discovery source bundle is dirty relative to generating commit")
    files: list[dict[str, str]] = []
    for relative in DISCOVERY_SOURCE_PATHS:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f"discovery source bundle path is unavailable: {relative}")
        files.append({"path": relative, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    if files[0] != {
        "path": "configs/revision_v1/discovery_queries.yaml",
        "sha256": config.sha256,
    }:
        raise RuntimeError("loaded discovery config is not the frozen source-bundle config")
    source_tree_sha256 = hashlib.sha256(_canonical_json(files)).hexdigest()
    return DiscoveryRunIdentity(
        run_id,
        config.sha256,
        tuple(query.query_id for query in config.queries),
        tuple((row["path"], row["sha256"]) for row in files),
        source_tree_sha256,
    )


class RetrievalFailureKind(StrEnum):
    HTTP = "HTTP"
    TRANSPORT = "TRANSPORT"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    INCOMPLETE_RESULTS = "INCOMPLETE_RESULTS"
    CAP_COLLISION = "CAP_COLLISION"
    PAGINATION = "PAGINATION"
    SOURCE_DRIFT = "SOURCE_DRIFT"
    QUERY_SCOPE_VIOLATION = "QUERY_SCOPE_VIOLATION"


@dataclass(frozen=True)
class RetrievalFailure:
    kind: RetrievalFailureKind
    query_id: str
    partition_id: str | None
    page: int | None
    message: str
    status_code: int | None = None


class GitHubRetrievalError(RuntimeError):
    """A structured GitHub retrieval failure safe for logs and reports."""

    def __init__(self, failure: RetrievalFailure) -> None:
        super().__init__(failure.message)
        self.failure = failure


class ExclusiveDiscoveryRunLock:
    """Prevent concurrent live writers from sharing one discovery cache."""

    def __init__(self, cache_root: Path) -> None:
        self.path = cache_root / ".execute.lock"
        self._handle: Any | None = None

    def __enter__(self) -> ExclusiveDiscoveryRunLock:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            raise RuntimeError(
                f"another live discovery process owns cache lock: {self.path}"
            ) from None
        handle.seek(0)
        handle.truncate()
        handle.write(json.dumps({"pid": os.getpid()}, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
        self._handle = handle
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        if self._handle is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
            self._handle.close()
            self._handle = None


@dataclass(frozen=True)
class CachedJsonResponse:
    payload: Mapping[str, Any]
    status_code: int
    etag: str | None
    record_id: str
    body_sha256: str
    attempts: tuple[tuple[str, str, int, str], ...]


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _canonical_json(value: object) -> bytes:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return (text + "\n").encode("utf-8")


def _write_immutable(path: Path, content: bytes) -> None:
    """Create *path* once, accepting only byte-identical replay."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise RuntimeError(f"immutable cache path contains a symlink: {path}")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        if path.read_bytes() != content:
            raise RuntimeError(f"immutable cache collision: {path}") from None
        return
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _publish_immutable(path: Path, content: bytes) -> None:
    """Atomically publish an immutable regular file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_symlink() or path.read_bytes() != content:
            raise RuntimeError(f"immutable cache collision: {path}")
        return
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if path.is_symlink() or path.read_bytes() != content:
                raise RuntimeError(f"immutable cache collision: {path}") from None
    finally:
        temporary.unlink(missing_ok=True)


class ImmutableResponseCache:
    """Append-only raw response bodies and credential-free request manifests."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def begin_request(
        self,
        *,
        context: ReceiptContext,
        transport_attempt: int,
        method: str,
        url: str,
        request_parameters: Mapping[str, str | int],
    ) -> str:
        """Publish a run-scoped write-ahead event before network I/O."""
        if (self.root / "run_manifest.json").exists():
            raise RuntimeError("schema-v4 run is finalized; requests are forbidden")
        coordinates = {
            "schema_version": 4,
            "attempt_id": context.attempt_id,
            "run_identity_sha256": context.run_identity_sha256,
            "query_id": context.query_id,
            "partition_id": context.partition_id,
            "role": context.role,
            "page": context.page,
            "semantic_attempt": context.semantic_attempt,
            "transport_attempt": transport_attempt,
            "method": method,
            "url": url,
            "request_parameters": dict(sorted(request_parameters.items())),
        }
        event_id = hashlib.sha256(_canonical_json(coordinates)).hexdigest()
        event_root = self.root / "wal" / context.attempt_id / event_id
        _publish_immutable(event_root / "pre_request.json", _canonical_json(coordinates))
        return event_id

    def seal_request_event(
        self, *, attempt_id: str, event_id: str, status: str, record_id: str | None
    ) -> None:
        if status not in {"RESPONSE_PUBLISHED", "TRANSPORT_ERROR", "RECOVERED_INTERRUPTED"}:
            raise ValueError("invalid request-event terminal status")
        _publish_immutable(
            self.root / "wal" / attempt_id / event_id / "terminal.json",
            _canonical_json(
                {
                    "schema_version": 4,
                    "attempt_id": attempt_id,
                    "event_id": event_id,
                    "status": status,
                    "record_id": record_id,
                }
            ),
        )

    def store(
        self,
        *,
        method: str,
        url: str,
        request_parameters: Mapping[str, str | int],
        api_version: str,
        started_at: datetime,
        completed_at: datetime,
        response: httpx.Response,
        context: ReceiptContext | None = None,
        receipt_role: str | None = None,
        transport_attempt: int = 0,
        wal_event_id: str | None = None,
    ) -> tuple[str, str]:
        body = response.content
        body_sha256 = hashlib.sha256(body).hexdigest()
        identity = {
            "method": method,
            "url": url,
            "request_parameters": dict(sorted(request_parameters.items())),
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
            "status_code": response.status_code,
            "body_sha256": body_sha256,
        }
        record_id = hashlib.sha256(_canonical_json(identity)).hexdigest()
        manifest = {
            "schema_version": 4 if context is not None else 2,
            "record_id": record_id,
            **identity,
            "request_headers": {
                "Accept": _ACCEPT,
                "X-GitHub-Api-Version": api_version,
            },
            "response": {
                "content_type": response.headers.get("content-type"),
                "etag": response.headers.get("etag"),
                "retry_after": response.headers.get("retry-after"),
                "rate_limit_limit": response.headers.get("x-ratelimit-limit"),
                "rate_limit_remaining": response.headers.get("x-ratelimit-remaining"),
                "rate_limit_reset": response.headers.get("x-ratelimit-reset"),
            },
        }
        if context is None:
            _write_immutable(self.root / "raw" / f"{record_id}.body", body)
            _write_immutable(
                self.root / "requests" / f"{record_id}.json", _canonical_json(manifest)
            )
        else:
            if (self.root / "run_manifest.json").exists():
                raise RuntimeError("schema-v4 run is finalized; receipt writes are forbidden")
            if wal_event_id is None or not _SHA256.fullmatch(wal_event_id):
                raise RuntimeError("schema-v4 receipt lacks a write-ahead event")
            persisted_role = receipt_role or context.role
            if persisted_role not in {
                "START_PROBE",
                "START_LEAF",
                "END_LEAF",
                "TRANSPORT_RETRY",
                "TRANSPORT_FAILURE_DIAGNOSTIC",
                "SEMANTIC_RETRY_REJECTED",
            }:
                raise RuntimeError("schema-v4 receipt role is invalid")
            manifest.update(
                {
                    "attempt_id": context.attempt_id,
                    "run_identity_sha256": context.run_identity_sha256,
                    "query_id": context.query_id,
                    "partition_id": context.partition_id,
                    "role": persisted_role,
                    "scientific_role": context.role,
                    "page": context.page,
                    "semantic_attempt": context.semantic_attempt,
                    "transport_attempt": transport_attempt,
                    "wal_event_id": wal_event_id,
                }
            )
            self._publish_pair(
                record_id,
                _canonical_json(manifest),
                body,
                attempt_id=context.attempt_id,
                event_id=wal_event_id,
            )
            self.seal_request_event(
                attempt_id=context.attempt_id,
                event_id=wal_event_id,
                status="RESPONSE_PUBLISHED",
                record_id=record_id,
            )
        return record_id, body_sha256

    def _publish_pair(
        self,
        record_id: str,
        manifest: bytes,
        body: bytes,
        *,
        attempt_id: str,
        event_id: str,
    ) -> None:
        """Publish a receipt pair with one same-filesystem directory rename."""
        receipt_root = self.root / "receipts"
        receipt_root.mkdir(parents=True, exist_ok=True)
        target = receipt_root / record_id
        if target.exists():
            if (target / "manifest.json").read_bytes() != manifest or (
                target / "body"
            ).read_bytes() != body:
                raise RuntimeError(f"immutable cache collision: {target}")
            return
        staging_parent = self.root / "staging" / attempt_id / event_id
        staging_parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=f"{record_id}.", dir=staging_parent))
        may_remove_temporary = False
        try:
            _write_immutable(temporary / "manifest.json", manifest)
            _write_immutable(temporary / "body", body)
            os.rename(temporary, target)
            may_remove_temporary = True
        except FileExistsError:
            if (target / "manifest.json").read_bytes() != manifest or (
                target / "body"
            ).read_bytes() != body:
                raise RuntimeError(f"immutable cache collision: {target}") from None
            may_remove_temporary = True
        finally:
            if may_remove_temporary and temporary.exists():
                for child in temporary.iterdir():
                    child.unlink()
                temporary.rmdir()


class GitHubCodeSearchClient:
    """Rate-aware GitHub REST client with immutable response capture."""

    def __init__(
        self,
        *,
        token: str,
        api_version: str,
        cache: ImmutableResponseCache,
        retry_schedule_seconds: Sequence[int],
        transport: httpx.BaseTransport | None = None,
        base_url: str = "https://api.github.com",
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not token:
            raise ValueError("GitHub token must not be empty")
        self.api_version = api_version
        self.cache = cache
        self.retry_schedule_seconds = tuple(retry_schedule_seconds)
        self._sleep = sleep
        self._now = now
        self._client = httpx.Client(
            base_url=base_url,
            transport=transport,
            headers={
                "Accept": _ACCEPT,
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": api_version,
                "User-Agent": "sbomtrail-revision-discovery",
            },
            timeout=30.0,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubCodeSearchClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_json(
        self,
        endpoint: str,
        parameters: Mapping[str, str | int],
        *,
        query_id: str,
        partition_id: str | None,
        page: int | None,
        receipt_context: ReceiptContext | None = None,
    ) -> CachedJsonResponse:
        attempts = len(self.retry_schedule_seconds) + 1
        last_failure: RetrievalFailure | None = None
        stored_attempts: list[tuple[str, str, int, str]] = []
        for attempt in range(attempts):
            wal_event_id: str | None = None
            if receipt_context is not None:
                wal_event_id = self.cache.begin_request(
                    context=receipt_context,
                    transport_attempt=attempt,
                    method="GET",
                    url=f"{str(self._client.base_url).rstrip('/')}{endpoint}",
                    request_parameters=parameters,
                )
            started_at = self._now()
            try:
                response = self._client.get(endpoint, params=parameters)
            except httpx.TransportError as error:
                if receipt_context is not None and wal_event_id is not None:
                    self.cache.seal_request_event(
                        attempt_id=receipt_context.attempt_id,
                        event_id=wal_event_id,
                        status="TRANSPORT_ERROR",
                        record_id=None,
                    )
                last_failure = RetrievalFailure(
                    RetrievalFailureKind.TRANSPORT,
                    query_id,
                    partition_id,
                    page,
                    f"GitHub transport failure: {type(error).__name__}",
                )
                if attempt < attempts - 1:
                    self._sleep(float(self.retry_schedule_seconds[attempt]))
                    continue
                raise GitHubRetrievalError(last_failure) from error
            completed_at = self._now()
            receipt_role = receipt_context.role if receipt_context is not None else ""
            if receipt_context is not None and self._retryable(response):
                receipt_role = "TRANSPORT_RETRY"
            elif receipt_context is not None and response.status_code != 200:
                receipt_role = "TRANSPORT_FAILURE_DIAGNOSTIC"
            elif receipt_context is not None and response.status_code == 200:
                try:
                    role_payload = response.json()
                except ValueError:
                    role_payload = None
                if (
                    isinstance(role_payload, dict)
                    and role_payload.get("incomplete_results") is True
                ):
                    receipt_role = "SEMANTIC_RETRY_REJECTED"
            record_id, body_sha256 = self.cache.store(
                method="GET",
                url=str(response.request.url.copy_with(query=None)),
                request_parameters=parameters,
                api_version=self.api_version,
                started_at=started_at,
                completed_at=completed_at,
                response=response,
                context=receipt_context,
                receipt_role=receipt_role or None,
                transport_attempt=attempt,
                wal_event_id=wal_event_id,
            )
            stored_attempts.append((record_id, body_sha256, attempt, receipt_role))
            if self._retryable(response):
                last_failure = RetrievalFailure(
                    RetrievalFailureKind.HTTP,
                    query_id,
                    partition_id,
                    page,
                    f"retryable GitHub HTTP status {response.status_code}",
                    response.status_code,
                )
                if attempt < attempts - 1:
                    self._sleep(self._retry_delay(response, attempt))
                    continue
                raise GitHubRetrievalError(last_failure)
            if response.status_code != 200:
                raise GitHubRetrievalError(
                    RetrievalFailure(
                        RetrievalFailureKind.HTTP,
                        query_id,
                        partition_id,
                        page,
                        f"GitHub HTTP status {response.status_code}",
                        response.status_code,
                    )
                )
            try:
                payload = response.json()
            except ValueError as error:
                raise GitHubRetrievalError(
                    RetrievalFailure(
                        RetrievalFailureKind.INVALID_RESPONSE,
                        query_id,
                        partition_id,
                        page,
                        "GitHub response is not valid JSON",
                        response.status_code,
                    )
                ) from error
            if not isinstance(payload, dict):
                raise GitHubRetrievalError(
                    RetrievalFailure(
                        RetrievalFailureKind.INVALID_RESPONSE,
                        query_id,
                        partition_id,
                        page,
                        "GitHub response JSON is not an object",
                        response.status_code,
                    )
                )
            return CachedJsonResponse(
                payload,
                response.status_code,
                response.headers.get("etag"),
                record_id,
                body_sha256,
                tuple(stored_attempts),
            )
        assert last_failure is not None
        raise GitHubRetrievalError(last_failure)

    def _retryable(self, response: httpx.Response) -> bool:
        return response.status_code in _RETRYABLE_STATUS or (
            response.status_code == 403
            and (
                "retry-after" in response.headers
                or response.headers.get("x-ratelimit-remaining") == "0"
            )
        )

    def _retry_delay(self, response: httpx.Response, attempt: int) -> float:
        retry_after = response.headers.get("retry-after")
        if retry_after is not None:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                pass
        reset = response.headers.get("x-ratelimit-reset")
        if reset is not None:
            try:
                return max(0.0, float(reset) - self._now().timestamp())
            except ValueError:
                pass
        return float(self.retry_schedule_seconds[attempt])


@dataclass(frozen=True)
class DryRunQueryPlan:
    query_id: str
    channel: str
    base_query: str
    initial_partition: SizePartition


@dataclass(frozen=True)
class DryRunPlan:
    config_sha256: str
    manifest_version: str
    endpoint: str
    api_version: str
    per_page: int
    result_cap: int
    queries: tuple[DryRunQueryPlan, ...]
    network_requests_made: int = 0


@dataclass(frozen=True)
class QueryRetrieval:
    query_id: str
    memberships: tuple[RecallMembership, ...]
    start_boundaries: tuple[SearchBoundarySnapshot, ...]
    end_boundaries: tuple[SearchBoundarySnapshot, ...]
    drift: DriftComparison
    failures: tuple[RetrievalFailure, ...]
    receipt_lineage: tuple[ReceiptLink, ...] = ()

    @property
    def complete(self) -> bool:
        return not self.failures and self.drift.stable


@dataclass(frozen=True)
class DiscoveryRetrievalResult:
    config_sha256: str
    queries: tuple[QueryRetrieval, ...]
    diagnostics: MembershipDiagnostics

    @property
    def failures(self) -> tuple[RetrievalFailure, ...]:
        return tuple(failure for query in self.queries for failure in query.failures)

    @property
    def complete(self) -> bool:
        return not self.failures and all(query.complete for query in self.queries)


def _boundary_dict(row: SearchBoundarySnapshot) -> dict[str, object]:
    return {
        "partition_id": row.partition_id,
        "total_count": row.total_count,
        "blob_keys": row.blob_keys,
    }


def _inventory_files(
    run_root: Path, relative_root: str, allowed_names: tuple[str, ...] | None
) -> list[dict[str, str]]:
    root = run_root / relative_root
    if not root.exists():
        return []
    rows = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if allowed_names is not None and path.name not in allowed_names:
            continue
        rows.append(
            {
                "path": path.relative_to(run_root).as_posix(),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    return rows


def _receipt_inventory(run_root: Path) -> list[dict[str, str]]:
    root = run_root / "receipts"
    if not root.exists():
        return []
    rows: list[dict[str, str]] = []
    for receipt in sorted(path for path in root.iterdir() if path.is_dir()):
        manifest = receipt / "manifest.json"
        body = receipt / "body"
        if set(path.name for path in receipt.iterdir()) != {"manifest.json", "body"}:
            raise RuntimeError(f"non-atomic receipt pair: {receipt}")
        rows.append(
            {
                "record_id": receipt.name,
                "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "body_sha256": hashlib.sha256(body.read_bytes()).hexdigest(),
            }
        )
    return rows


class DiscoveryCheckpointStore:
    """Append-only schema-v4 attempt and terminal-run store."""

    def __init__(
        self,
        root: Path,
        config_sha256: str,
        run_identity: DiscoveryRunIdentity,
    ) -> None:
        self.run_root = root.parent if root.name == "checkpoints" else root
        self.root = self.run_root / "attempts"
        self.config_sha256 = config_sha256
        self.run_identity = run_identity
        self.scientific_config: DiscoveryConfig | None = None
        if config_sha256 != run_identity.config_sha256:
            raise RuntimeError("run identity/config mismatch")
        self._initialize_identity()

    def bind_config(self, config: DiscoveryConfig) -> None:
        if config.sha256 != self.config_sha256:
            raise RuntimeError("checkpoint store/config mismatch")
        self.scientific_config = config

    @property
    def finalized(self) -> bool:
        return (self.run_root / "run_manifest.json").exists()

    def _assert_open(self) -> None:
        if self.finalized:
            raise RuntimeError("schema-v4 run is finalized and immutable")

    def _initialize_identity(self) -> None:
        payload = {
            "schema_version": 4,
            "run_id": self.run_identity.run_id,
            "run_identity_sha256": self.run_identity.identity_sha256,
            "config_sha256": self.run_identity.config_sha256,
            "ordered_query_ids": list(self.run_identity.ordered_query_ids),
            "source_manifest": [
                {"path": path, "sha256": digest}
                for path, digest in self.run_identity.source_manifest
            ],
            "source_tree_sha256": self.run_identity.source_tree_sha256,
        }
        _publish_immutable(self.run_root / "run_identity.json", _canonical_json(payload))

    def record_invocation(
        self,
        *,
        code_commit: str,
        dependency_lock_sha256: str,
        api_version: str,
        repository_root: Path | None = None,
    ) -> Path:
        self._assert_open()
        if not _SHA1.fullmatch(code_commit) or not _SHA256.fullmatch(dependency_lock_sha256):
            raise RuntimeError("invalid invocation provenance")
        if repository_root is not None:
            self._verify_invocation_commit(
                repository_root.resolve(), code_commit, dependency_lock_sha256
            )
        root = self.run_root / "invocations"
        sequence = len(tuple(root.glob("invocation-*.json"))) + 1 if root.exists() else 1
        path = root / f"invocation-{sequence:04d}.json"
        payload = {
            "schema_version": 4,
            "run_identity_sha256": self.run_identity.identity_sha256,
            "code_commit": code_commit,
            "dependency_lock_sha256": dependency_lock_sha256,
            "api_version": api_version,
            "python_version": sys.version.split()[0],
            "operating_environment": platform.platform(),
        }
        _publish_immutable(path, _canonical_json(payload))
        return path

    def _verify_invocation_commit(
        self, repository_root: Path, code_commit: str, dependency_lock_sha256: str
    ) -> None:
        for relative, expected_hash in self.run_identity.source_manifest:
            content = subprocess.run(
                ["git", "show", f"{code_commit}:{relative}"],
                cwd=repository_root,
                check=True,
                capture_output=True,
            ).stdout
            if hashlib.sha256(content).hexdigest() != expected_hash:
                raise RuntimeError(f"source bundle does not match invocation commit: {relative}")
        lock_content = subprocess.run(
            ["git", "show", f"{code_commit}:uv.lock"],
            cwd=repository_root,
            check=True,
            capture_output=True,
        ).stdout
        if hashlib.sha256(lock_content).hexdigest() != dependency_lock_sha256:
            raise RuntimeError("dependency lock does not match invocation commit")

    def recover_interrupted(self) -> tuple[str, ...]:
        """Seal every previously started unterminated attempt exactly once."""
        self._assert_open()
        recovered: list[str] = []
        self._recover_wal()
        if not self.root.exists():
            return ()
        for manifest_path in sorted(self.root.glob("*/manifest.json")):
            attempt_root = manifest_path.parent
            terminal = attempt_root / "terminal.json"
            if not terminal.exists():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                _publish_immutable(
                    terminal,
                    _canonical_json(
                        {
                            "schema_version": 4,
                            "attempt_id": manifest["attempt_id"],
                            "run_identity_sha256": self.run_identity.identity_sha256,
                            "query_id": manifest["query_id"],
                            "status": "INTERRUPTED",
                            "checkpoint": None,
                            "failures": [
                                {
                                    "kind": "INTERRUPTED",
                                    "message": (
                                        "attempt lacked an atomic terminal marker at recovery"
                                    ),
                                }
                            ],
                        }
                    ),
                )
                recovered.append(str(manifest["attempt_id"]))
        return tuple(recovered)

    def _recover_wal(self) -> None:
        self._recover_staging()
        wal_root = self.run_root / "wal"
        if not wal_root.exists():
            return
        cache = ImmutableResponseCache(self.run_root)
        for event_root in sorted(wal_root.glob("*/*")):
            if not event_root.is_dir() or event_root.is_symlink():
                raise RuntimeError(f"invalid discovery WAL entry: {event_root}")
            if (event_root / "terminal.json").exists():
                continue
            pre_request = json.loads((event_root / "pre_request.json").read_text(encoding="utf-8"))
            event_id = event_root.name
            attempt_id = event_root.parent.name
            if pre_request.get("attempt_id") != attempt_id:
                raise RuntimeError(f"WAL attempt binding mismatch: {event_root}")
            linked: list[str] = []
            receipt_root = self.run_root / "receipts"
            if receipt_root.exists():
                for manifest_path in receipt_root.glob("*/manifest.json"):
                    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if payload.get("wal_event_id") == event_id:
                        linked.append(str(payload.get("record_id")))
            if len(linked) > 1:
                raise RuntimeError(f"WAL event owns multiple receipts: {event_id}")
            cache.seal_request_event(
                attempt_id=attempt_id,
                event_id=event_id,
                status=("RESPONSE_PUBLISHED" if linked else "RECOVERED_INTERRUPTED"),
                record_id=linked[0] if linked else None,
            )

    def _recover_staging(self) -> None:
        staging_root = self.run_root / "staging"
        if not staging_root.exists():
            return
        for staged in sorted(path for path in staging_root.rglob("*") if path.is_dir()):
            if not any(staged.iterdir()):
                continue
            relative = staged.relative_to(staging_root)
            if len(relative.parts) != 3:
                continue
            attempt_id, event_id, staged_name = relative.parts
            quarantine = self.run_root / "quarantine" / attempt_id / event_id / staged_name
            quarantine.parent.mkdir(parents=True, exist_ok=True)
            if quarantine.exists():
                raise RuntimeError(f"staging quarantine collision: {quarantine}")
            os.rename(staged, quarantine)
            _publish_immutable(
                quarantine.parent / f"{staged_name}.recovery.json",
                _canonical_json(
                    {
                        "schema_version": 4,
                        "attempt_id": attempt_id,
                        "event_id": event_id,
                        "staged_name": staged_name,
                        "status": "QUARANTINED_INCOMPLETE_PAIR",
                    }
                ),
            )

    def begin_attempt(self, query: QueryDefinition) -> str:
        self._assert_open()
        roots = sorted(self.root.glob(f"{query.query_id}-attempt-*")) if self.root.exists() else []
        attempt_id = f"{query.query_id}-attempt-{len(roots) + 1:04d}"
        payload = {
            "schema_version": 4,
            "attempt_id": attempt_id,
            "run_identity_sha256": self.run_identity.identity_sha256,
            "query_id": query.query_id,
        }
        _publish_immutable(self.root / attempt_id / "manifest.json", _canonical_json(payload))
        return attempt_id

    def finish_attempt(self, attempt_id: str, query: QueryRetrieval) -> None:
        self._assert_open()
        attempt_root = self.root / attempt_id
        manifest = json.loads((attempt_root / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("query_id") != query.query_id:
            raise RuntimeError("attempt/query mismatch")
        checkpoint = None
        status = "INCOMPLETE_DIAGNOSTIC"
        if query.complete:
            if self.scientific_config is None:
                raise RuntimeError("checkpoint store is not bound to a discovery config")
            definition = self.scientific_config.query_by_id.get(query.query_id)
            if definition is None:
                raise RuntimeError("attempt query is outside the bound config")
            from .discovery_run_diagnostics import (
                validate_query_evidence_before_acceptance,
            )

            validate_query_evidence_before_acceptance(
                config=self.scientific_config,
                identity=self.run_identity,
                definition=definition,
                run_root=self.run_root,
                attempt_id=attempt_id,
                candidate=query,
            )
            status = "ACCEPTED"
            checkpoint = {
                "query_id": query.query_id,
                "memberships": [asdict(row) for row in query.memberships],
                "start_boundaries": [_boundary_dict(row) for row in query.start_boundaries],
                "end_boundaries": [_boundary_dict(row) for row in query.end_boundaries],
                "receipt_lineage": [asdict(row) for row in query.receipt_lineage],
            }
        terminal = {
            "schema_version": 4,
            "attempt_id": attempt_id,
            "run_identity_sha256": self.run_identity.identity_sha256,
            "query_id": query.query_id,
            "status": status,
            "checkpoint": checkpoint,
            "failures": [asdict(row) for row in query.failures],
        }
        _publish_immutable(attempt_root / "terminal.json", _canonical_json(terminal))

    def load(self, query: QueryDefinition) -> QueryRetrieval | None:
        accepted: list[tuple[str, Path]] = []
        if self.root.exists():
            for path in sorted(self.root.glob(f"{query.query_id}-attempt-*/terminal.json")):
                payload = json.loads(path.read_text(encoding="utf-8"))
                if payload.get("status") == "ACCEPTED":
                    accepted.append((str(payload.get("attempt_id")), path))
        if not accepted:
            return None
        if len(accepted) != 1:
            raise RuntimeError("query has multiple accepted attempts")
        from .discovery_run_diagnostics import validate_query_checkpoint

        if self.scientific_config is None:
            raise RuntimeError("checkpoint store is not bound to a discovery config")
        return validate_query_checkpoint(
            config=self.scientific_config,
            identity=self.run_identity,
            query=query,
            run_root=self.run_root,
            terminal_path=accepted[0][1],
        )

    def finalize(self, queries: Sequence[QueryRetrieval]) -> Path:
        self._assert_open()
        if tuple(query.query_id for query in queries) != self.run_identity.ordered_query_ids:
            raise RuntimeError("cannot finalize mismatched query inventory")
        checkpoint_sha256: dict[str, str] = {}
        checkpoint_paths: dict[str, str] = {}
        if self.scientific_config is None:
            raise RuntimeError("checkpoint store is not bound to a discovery config")
        validated_queries: list[QueryRetrieval] = []
        for definition, query in zip(self.scientific_config.queries, queries, strict=True):
            replayed = self.load(definition)
            if replayed is None or not replayed.complete or replayed != query:
                raise RuntimeError(f"cannot finalize without accepted checkpoint: {query.query_id}")
            validated_queries.append(replayed)
            paths = []
            for path in self.root.glob(f"{query.query_id}-attempt-*/terminal.json"):
                if json.loads(path.read_text(encoding="utf-8")).get("status") == "ACCEPTED":
                    paths.append(path)
            path = paths[0]
            relative = path.relative_to(self.run_root).as_posix()
            checkpoint_paths[query.query_id] = relative
            checkpoint_sha256[query.query_id] = hashlib.sha256(path.read_bytes()).hexdigest()
        attempts = _inventory_files(self.run_root, "attempts", ("manifest.json", "terminal.json"))
        receipts = _receipt_inventory(self.run_root)
        invocations = _inventory_files(self.run_root, "invocations", None)
        wal = _inventory_files(self.run_root, "wal", ("pre_request.json", "terminal.json"))
        staging = _inventory_files(self.run_root, "staging", None)
        if staging:
            raise RuntimeError("cannot finalize with staged receipt evidence")
        quarantine = _inventory_files(self.run_root, "quarantine", None)
        manifest = {
            "schema_version": 4,
            "status": "STATIC_SEARCH_COMPLETE",
            "run_id": self.run_identity.run_id,
            "run_identity_sha256": self.run_identity.identity_sha256,
            "config_sha256": self.run_identity.config_sha256,
            "source_tree_sha256": self.run_identity.source_tree_sha256,
            "ordered_query_ids": list(self.run_identity.ordered_query_ids),
            "checkpoint_paths": checkpoint_paths,
            "checkpoint_sha256": checkpoint_sha256,
            "attempt_inventory": attempts,
            "receipt_inventory": receipts,
            "invocation_inventory": invocations,
            "wal_inventory": wal,
            "staging_inventory": staging,
            "quarantine_inventory": quarantine,
        }
        from .discovery_run_diagnostics import validate_v4_pre_finalization

        validate_v4_pre_finalization(
            config=self.scientific_config,
            identity=self.run_identity,
            run_root=self.run_root,
            prospective_manifest=manifest,
            expected_queries=tuple(validated_queries),
        )
        path = self.run_root / "run_manifest.json"
        _publish_immutable(path, _canonical_json(manifest))
        return path


@dataclass(frozen=True)
class _PartitionRetrieval:
    snapshot: SearchBoundarySnapshot
    memberships: tuple[RecallMembership, ...]
    receipt_lineage: tuple[ReceiptLink, ...]


class GitHubDiscoveryOrchestrator:
    """Execute or dry-plan the frozen partitioned discovery manifest."""

    def __init__(
        self,
        config: DiscoveryConfig,
        client: GitHubCodeSearchClient | None,
        checkpoint_store: DiscoveryCheckpointStore | None = None,
    ) -> None:
        self.config = config
        self.client = client
        self.checkpoint_store = checkpoint_store
        if checkpoint_store is not None:
            checkpoint_store.bind_config(config)
        self._attempt_id: str | None = None

    def dry_run(self) -> DryRunPlan:
        initial = SizePartition(self.config.minimum_file_size, self.config.maximum_file_size)
        return DryRunPlan(
            self.config.sha256,
            self.config.manifest_version,
            self.config.endpoint,
            self.config.github_api_version,
            self.config.per_page,
            self.config.result_cap,
            tuple(
                DryRunQueryPlan(query.query_id, query.channel, query.query, initial)
                for query in self.config.queries
            ),
        )

    def run(self) -> DiscoveryRetrievalResult:
        if self.checkpoint_store is not None and not self.checkpoint_store.finalized:
            self.checkpoint_store.recover_interrupted()
        retrieved_rows: list[QueryRetrieval] = []
        for query in self.config.queries:
            checkpoint = self.checkpoint_store.load(query) if self.checkpoint_store else None
            if checkpoint is None and self.client is None:
                raise RuntimeError("uncached query execution requires a GitHub client")
            if checkpoint is None and self.checkpoint_store is not None:
                self._attempt_id = self.checkpoint_store.begin_attempt(query)
            query_result = checkpoint if checkpoint is not None else self._run_query(query)
            if checkpoint is None and self.checkpoint_store is not None:
                assert self._attempt_id is not None
                self.checkpoint_store.finish_attempt(self._attempt_id, query_result)
                self._attempt_id = None
            retrieved_rows.append(query_result)
        retrieved_queries = tuple(retrieved_rows)
        if (
            self.checkpoint_store is not None
            and all(query.complete for query in retrieved_queries)
            and not self.checkpoint_store.finalized
        ):
            self.checkpoint_store.finalize(retrieved_queries)
        memberships = [row for query in retrieved_queries for row in query.memberships]
        query_order = tuple(query.query_id for query in self.config.queries)
        channel_order = tuple(dict.fromkeys(query.channel for query in self.config.queries))
        diagnostics = membership_diagnostics(
            memberships, query_order=query_order, channel_order=channel_order
        )
        return DiscoveryRetrievalResult(self.config.sha256, retrieved_queries, diagnostics)

    def _run_query(self, query: QueryDefinition) -> QueryRetrieval:
        failures: list[RetrievalFailure] = []
        leaves: list[_PartitionRetrieval] = []
        lineage: list[ReceiptLink] = []
        try:
            diagnostic = self._fetch_one_page(
                query, None, role="START_PROBE", preserve_memberships=False
            )
            lineage.extend(diagnostic.receipt_lineage)
            if diagnostic.snapshot.total_count <= self.config.per_page:
                leaf = self._fetch_one_page(
                    query, None, role="START_LEAF", preserve_memberships=True
                )
                lineage.extend(leaf.receipt_lineage)
                leaves.append(leaf)
            else:
                initial = SizePartition(
                    self.config.minimum_file_size, self.config.maximum_file_size
                )
                self._walk_partition(query, initial, leaves, failures, lineage)
        except GitHubRetrievalError as error:
            failures.append(error.failure)

        end_boundaries: list[SearchBoundarySnapshot] = []
        if not failures:
            for leaf in leaves:
                partition = _partition_from_id(leaf.snapshot.partition_id)
                try:
                    end = self._fetch_partition(
                        query, partition, preserve_memberships=False, phase="end"
                    )
                    end_boundaries.append(end.snapshot)
                    lineage.extend(end.receipt_lineage)
                except GitHubRetrievalError as error:
                    failures.append(error.failure)
        start_boundaries = tuple(sorted(leaf.snapshot for leaf in leaves))
        drift = compare_search_boundaries(start_boundaries, tuple(sorted(end_boundaries)))
        if not drift.stable:
            failures.append(
                RetrievalFailure(
                    RetrievalFailureKind.SOURCE_DRIFT,
                    query.query_id,
                    None,
                    None,
                    "start/end search boundaries differ",
                )
            )
        memberships = tuple(sorted(row for leaf in leaves for row in leaf.memberships))
        return QueryRetrieval(
            query.query_id,
            memberships,
            start_boundaries,
            tuple(sorted(end_boundaries)),
            drift,
            tuple(failures),
            tuple(lineage),
        )

    def _walk_partition(
        self,
        query: QueryDefinition,
        partition: SizePartition,
        leaves: list[_PartitionRetrieval],
        failures: list[RetrievalFailure],
        lineage: list[ReceiptLink],
    ) -> None:
        try:
            retrieved = self._fetch_one_page(
                query, partition, role="START_PROBE", preserve_memberships=False
            )
            lineage.extend(retrieved.receipt_lineage)
        except GitHubRetrievalError as error:
            failures.append(error.failure)
            return
        decision = partition_action(
            PartitionObservation(partition, retrieved.snapshot.total_count, False),
            result_cap=self.config.per_page,
            maximum_retries=self.config.maximum_retries,
        )
        if decision.action is PartitionAction.RETRIEVE_SINGLE_PAGE:
            try:
                leaf = self._fetch_one_page(
                    query, partition, role="START_LEAF", preserve_memberships=True
                )
                lineage.extend(leaf.receipt_lineage)
                leaves.append(leaf)
            except GitHubRetrievalError as error:
                failures.append(error.failure)
        elif decision.action is PartitionAction.BISECT:
            for child in decision.children:
                self._walk_partition(query, child, leaves, failures, lineage)
        else:
            failures.append(
                RetrievalFailure(
                    RetrievalFailureKind.CAP_COLLISION,
                    query.query_id,
                    _partition_id(query.query_id, partition),
                    None,
                    decision.reason or "partition cannot be completed",
                )
            )

    def _fetch_partition(
        self,
        query: QueryDefinition,
        partition: SizePartition | None,
        *,
        preserve_memberships: bool,
        phase: str,
    ) -> _PartitionRetrieval:
        if phase != "end":
            raise RuntimeError("schema-v4 compatibility wrapper only permits end replay")
        return self._fetch_one_page(
            query, partition, role="END_LEAF", preserve_memberships=preserve_memberships
        )

    def _fetch_one_page(
        self,
        query: QueryDefinition,
        partition: SizePartition | None,
        *,
        role: str,
        preserve_memberships: bool,
    ) -> _PartitionRetrieval:
        """Retrieve exactly page one for a probe, start leaf, or end leaf."""
        assert self.client is not None
        if role not in {"START_PROBE", "START_LEAF", "END_LEAF"}:
            raise ValueError(f"invalid schema-v4 request role: {role}")
        partition_id = _partition_id(query.query_id, partition)
        search_query = query.query if partition is None else f"{query.query} {partition.qualifier}"
        first: Mapping[str, Any] | None = None
        lineage: list[ReceiptLink] = []
        for semantic_attempt in range(self.config.maximum_retries + 1):
            if self._attempt_id is None:
                raise RuntimeError("schema-v4 request lacks an active attempt")
            context = ReceiptContext(
                attempt_id=self._attempt_id,
                run_identity_sha256=(
                    self.checkpoint_store.run_identity.identity_sha256
                    if self.checkpoint_store is not None
                    else ""
                ),
                query_id=query.query_id,
                partition_id=partition_id,
                role=role,
                page=1,
                semantic_attempt=semantic_attempt,
            )
            response = self.client.get_json(
                self.config.endpoint,
                {"q": search_query, "per_page": self.config.per_page, "page": 1},
                query_id=query.query_id,
                partition_id=partition_id,
                page=1,
                receipt_context=context,
            )
            first = response.payload
            lineage.extend(
                _receipt_links(
                    response,
                    query=query,
                    partition_id=partition_id,
                    page=1,
                    role=role,
                    semantic_attempt=semantic_attempt,
                    attempt_id=self._attempt_id,
                    run_identity_sha256=context.run_identity_sha256,
                )
            )
            if first.get("incomplete_results") is not True:
                break
            if semantic_attempt < self.config.maximum_retries:
                self.client._sleep(  # noqa: SLF001 - frozen semantic retry schedule
                    float(self.config.retry_schedule_seconds[semantic_attempt])
                )
        assert first is not None
        if first.get("incomplete_results") is True:
            raise GitHubRetrievalError(
                RetrievalFailure(
                    RetrievalFailureKind.INCOMPLETE_RESULTS,
                    query.query_id,
                    partition_id,
                    1,
                    "incomplete_results remained true after frozen retries",
                )
            )
        total_count = first.get("total_count")
        if not isinstance(total_count, int) or isinstance(total_count, bool) or total_count < 0:
            raise _invalid_response(query.query_id, partition_id, 1, "invalid total_count")
        items = _items(first, query.query_id, partition_id, 1)
        if any(
            isinstance(item.get("path"), str)
            and not workflow_path_in_scope(query, str(item["path"]))
            for item in items
        ):
            raise GitHubRetrievalError(
                RetrievalFailure(
                    RetrievalFailureKind.QUERY_SCOPE_VIOLATION,
                    query.query_id,
                    partition_id,
                    1,
                    "returned path is outside the declared workflow extension family",
                )
            )
        keys = _blob_keys(items, query.query_id, partition_id, 1)
        if role != "START_PROBE" and (
            total_count > self.config.per_page
            or len(items) != total_count
            or len(keys) != total_count
        ):
            raise GitHubRetrievalError(
                RetrievalFailure(
                    RetrievalFailureKind.PAGINATION,
                    query.query_id,
                    partition_id,
                    1,
                    "schema-v4 leaf requires len(items)=unique keys=total_count<=per_page",
                )
            )
        memberships = (
            _recall_memberships(items, query, partition_id) if preserve_memberships else ()
        )
        return _PartitionRetrieval(
            SearchBoundarySnapshot(partition_id, total_count, keys),
            memberships,
            tuple(lineage),
        )


def _receipt_links(
    response: CachedJsonResponse,
    *,
    query: QueryDefinition,
    partition_id: str,
    page: int,
    role: str,
    semantic_attempt: int,
    attempt_id: str,
    run_identity_sha256: str,
) -> tuple[ReceiptLink, ...]:
    links: list[ReceiptLink] = []
    for record_id, body_sha256, transport_attempt, receipt_role in response.attempts:
        links.append(
            ReceiptLink(
                record_id=record_id,
                body_sha256=body_sha256,
                query_id=query.query_id,
                partition_id=partition_id,
                page=page,
                role=receipt_role,
                phase="end" if role == "END_LEAF" else "start",
                semantic_attempt=semantic_attempt,
                transport_attempt=transport_attempt,
                scientific_role=role,
                attempt_id=attempt_id,
                run_identity_sha256=run_identity_sha256,
            )
        )
    return tuple(links)


def _partition_id(query_id: str, partition: SizePartition | None) -> str:
    if partition is None:
        return f"{query_id}:unpartitioned"
    return f"{query_id}:size-{partition.minimum}-{partition.maximum}"


def _partition_from_id(partition_id: str) -> SizePartition | None:
    suffix = partition_id.rsplit(":", 1)[-1]
    if suffix == "unpartitioned":
        return None
    if not suffix.startswith("size-"):
        raise ValueError(f"invalid partition ID: {partition_id}")
    minimum, maximum = suffix.removeprefix("size-").split("-", 1)
    return SizePartition(int(minimum), int(maximum))


def _items(
    payload: Mapping[str, Any], query_id: str, partition_id: str, page: int
) -> list[Mapping[str, Any]]:
    items = payload.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise _invalid_response(query_id, partition_id, page, "items must be object list")
    return items


def _blob_keys(
    items: Sequence[Mapping[str, Any]],
    query_id: str,
    partition_id: str,
    page: int | None,
) -> tuple[tuple[str, str, str], ...]:
    keys: set[tuple[str, str, str]] = set()
    for item in items:
        repository = item.get("repository")
        path = item.get("path")
        blob_sha = item.get("sha")
        node_id = repository.get("node_id") if isinstance(repository, dict) else None
        if (
            not isinstance(node_id, str)
            or not node_id
            or not isinstance(path, str)
            or not path
            or not isinstance(blob_sha, str)
            or not blob_sha
        ):
            raise _invalid_response(
                query_id, partition_id, page, "item lacks repository.node_id, path, or sha"
            )
        keys.add((node_id, path, blob_sha))
    return tuple(sorted(keys))


def _recall_memberships(
    items: Sequence[Mapping[str, Any]], query: QueryDefinition, partition_id: str
) -> tuple[RecallMembership, ...]:
    """Preserve repository identity fields from the same search response."""

    rows: dict[tuple[str, str, str], RecallMembership] = {}
    for item in items:
        repository = item.get("repository")
        if not isinstance(repository, dict):
            raise _invalid_response(query.query_id, partition_id, None, "repository must be object")
        node_id = repository.get("node_id")
        full_name = repository.get("full_name")
        database_id = repository.get("id")
        path = item.get("path")
        blob_sha = item.get("sha")
        if (
            not isinstance(node_id, str)
            or not node_id
            or not isinstance(full_name, str)
            or not full_name
            or not isinstance(database_id, int)
            or isinstance(database_id, bool)
            or not isinstance(path, str)
            or not path
            or not isinstance(blob_sha, str)
            or not blob_sha
        ):
            raise _invalid_response(
                query.query_id,
                partition_id,
                None,
                "item lacks repository node/full-name/database identity, path, or sha",
            )
        key = (node_id, path, blob_sha)
        row = RecallMembership(
            query.query_id,
            query.channel,
            partition_id,
            node_id,
            path,
            blob_sha,
            full_name,
            database_id,
        )
        if key in rows and rows[key] != row:
            raise _invalid_response(
                query.query_id, partition_id, None, "repository identity drift within page set"
            )
        rows[key] = row
    return tuple(sorted(rows.values()))


def _invalid_response(
    query_id: str, partition_id: str, page: int | None, message: str
) -> GitHubRetrievalError:
    return GitHubRetrievalError(
        RetrievalFailure(
            RetrievalFailureKind.INVALID_RESPONSE,
            query_id,
            partition_id,
            page,
            message,
        )
    )
