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
import re
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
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
    PaginationCompleteness,
    PaginationReceipt,
    PartitionAction,
    PartitionObservation,
    QueryDefinition,
    RecallMembership,
    SearchBoundarySnapshot,
    SizePartition,
    compare_search_boundaries,
    membership_diagnostics,
    partition_action,
)

_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
_ACCEPT = "application/vnd.github+json"
_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
DISCOVERY_SOURCE_PATHS: tuple[str, ...] = (
    "configs/revision_v1/discovery_queries.yaml",
    "scripts/19_revision_candidate_discovery.py",
    "src/sbomtrail/revision/discovery.py",
    "src/sbomtrail/revision/github_discovery.py",
)


@dataclass(frozen=True)
class DiscoveryRunIdentity:
    """One coherent generating session for schema-v3 checkpoints."""

    run_id: str
    config_sha256: str
    code_commit: str
    source_tree_sha256: str

    @property
    def identity_sha256(self) -> str:
        return hashlib.sha256(
            _canonical_json(
                {
                    "run_id": self.run_id,
                    "config_sha256": self.config_sha256,
                    "code_commit": self.code_commit,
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
    source_tree_sha256 = hashlib.sha256(_canonical_json(files)).hexdigest()
    return DiscoveryRunIdentity(run_id, config.sha256, code_commit, source_tree_sha256)


class RetrievalFailureKind(StrEnum):
    HTTP = "HTTP"
    TRANSPORT = "TRANSPORT"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    INCOMPLETE_RESULTS = "INCOMPLETE_RESULTS"
    CAP_COLLISION = "CAP_COLLISION"
    PAGINATION = "PAGINATION"
    SOURCE_DRIFT = "SOURCE_DRIFT"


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
    attempts: tuple[tuple[str, str, int], ...]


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


class ImmutableResponseCache:
    """Append-only raw response bodies and credential-free request manifests."""

    def __init__(self, root: Path) -> None:
        self.root = root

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
            "schema_version": 2,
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
        _write_immutable(self.root / "raw" / f"{record_id}.body", body)
        _write_immutable(
            self.root / "requests" / f"{record_id}.json", _canonical_json(manifest)
        )
        return record_id, body_sha256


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
    ) -> CachedJsonResponse:
        attempts = len(self.retry_schedule_seconds) + 1
        last_failure: RetrievalFailure | None = None
        stored_attempts: list[tuple[str, str, int]] = []
        for attempt in range(attempts):
            started_at = self._now()
            try:
                response = self._client.get(endpoint, params=parameters)
            except httpx.TransportError as error:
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
            record_id, body_sha256 = self.cache.store(
                method="GET",
                url=str(response.request.url.copy_with(query=None)),
                request_parameters=parameters,
                api_version=self.api_version,
                started_at=started_at,
                completed_at=completed_at,
                response=response,
            )
            stored_attempts.append((record_id, body_sha256, attempt))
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


class DiscoveryCheckpointStore:
    """Immutable per-query checkpoints for safe resumable long searches."""

    def __init__(
        self,
        root: Path,
        config_sha256: str,
        run_identity: DiscoveryRunIdentity | None = None,
    ) -> None:
        self.root = root
        self.config_sha256 = config_sha256
        self.run_identity = run_identity

    def save(self, query: QueryRetrieval) -> None:
        if not query.complete:
            return
        if self.run_identity is not None:
            self._save_v3(query)
            return
        payload = {
            "schema_version": 2,
            "config_sha256": self.config_sha256,
            "query_id": query.query_id,
            "memberships": [
                {
                    "query_id": row.query_id,
                    "channel": row.channel,
                    "partition_id": row.partition_id,
                    "repository_node_id": row.repository_node_id,
                    "path": row.path,
                    "blob_sha": row.blob_sha,
                    "repository_full_name": row.repository_full_name,
                    "repository_database_id": row.repository_database_id,
                }
                for row in query.memberships
            ],
            "start_boundaries": [
                {
                    "partition_id": row.partition_id,
                    "total_count": row.total_count,
                    "blob_keys": row.blob_keys,
                }
                for row in query.start_boundaries
            ],
            "end_boundaries": [
                {
                    "partition_id": row.partition_id,
                    "total_count": row.total_count,
                    "blob_keys": row.blob_keys,
                }
                for row in query.end_boundaries
            ],
        }
        _write_immutable(
            self.root / f"{query.query_id}.json",
            _canonical_json(payload),
        )

    def _save_v3(self, query: QueryRetrieval) -> None:
        identity = self.run_identity
        assert identity is not None
        if not query.receipt_lineage:
            raise RuntimeError("schema-v3 checkpoint requires exact receipt lineage")
        payload = {
            "schema_version": 3,
            "run_id": identity.run_id,
            "run_identity_sha256": identity.identity_sha256,
            "config_sha256": identity.config_sha256,
            "code_commit": identity.code_commit,
            "source_tree_sha256": identity.source_tree_sha256,
            "query_id": query.query_id,
            "memberships": [asdict(row) for row in query.memberships],
            "start_boundaries": [
                {
                    "partition_id": row.partition_id,
                    "total_count": row.total_count,
                    "blob_keys": row.blob_keys,
                }
                for row in query.start_boundaries
            ],
            "end_boundaries": [
                {
                    "partition_id": row.partition_id,
                    "total_count": row.total_count,
                    "blob_keys": row.blob_keys,
                }
                for row in query.end_boundaries
            ],
            "receipt_lineage": [asdict(row) for row in query.receipt_lineage],
        }
        _write_immutable(self.root / f"{query.query_id}.json", _canonical_json(payload))

    def finalize(self, queries: Sequence[QueryRetrieval]) -> Path:
        """Write the one immutable v3 run root enumerating checkpoint hashes."""
        identity = self.run_identity
        if identity is None:
            raise RuntimeError("legacy checkpoint store cannot finalize a schema-v3 run")
        checkpoint_hashes: dict[str, str] = {}
        for query in queries:
            path = self.root / f"{query.query_id}.json"
            if not path.is_file():
                raise RuntimeError(f"cannot finalize without checkpoint: {query.query_id}")
            checkpoint_hashes[query.query_id] = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "schema_version": 3,
            "run_id": identity.run_id,
            "run_identity_sha256": identity.identity_sha256,
            "config_sha256": identity.config_sha256,
            "code_commit": identity.code_commit,
            "source_tree_sha256": identity.source_tree_sha256,
            "ordered_query_ids": [query.query_id for query in queries],
            "checkpoint_sha256": checkpoint_hashes,
        }
        path = self.root.parent / "run_manifest.json"
        _write_immutable(path, _canonical_json(manifest))
        return path

    def load(self, query: QueryDefinition) -> QueryRetrieval | None:
        path = self.root / f"{query.query_id}.json"
        if not path.is_file():
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
        schema_version = payload.get("schema_version")
        if schema_version not in {2, 3}:
            raise RuntimeError(f"checkpoint contract mismatch: {path}")
        if self.run_identity is not None and schema_version != 3:
            raise RuntimeError(f"pre-hardening checkpoint cannot resume v3 run: {path}")
        if (
            payload.get("config_sha256") != self.config_sha256
            or payload.get("query_id") != query.query_id
        ):
            raise RuntimeError(f"checkpoint contract mismatch: {path}")
        memberships = tuple(RecallMembership(**row) for row in payload["memberships"])
        start = tuple(
            SearchBoundarySnapshot(
                row["partition_id"],
                row["total_count"],
                tuple(tuple(item) for item in row["blob_keys"]),
            )
            for row in payload["start_boundaries"]
        )
        end = tuple(
            SearchBoundarySnapshot(
                row["partition_id"],
                row["total_count"],
                tuple(tuple(item) for item in row["blob_keys"]),
            )
            for row in payload["end_boundaries"]
        )
        drift = compare_search_boundaries(start, end)
        if not drift.stable:
            raise RuntimeError(f"complete checkpoint has drift: {path}")
        lineage = (
            tuple(ReceiptLink(**row) for row in payload.get("receipt_lineage", ()))
            if schema_version == 3
            else ()
        )
        if schema_version == 3:
            identity = self.run_identity
            if identity is None or any(
                payload.get(key) != value
                for key, value in {
                    "run_id": identity.run_id,
                    "run_identity_sha256": identity.identity_sha256,
                    "code_commit": identity.code_commit,
                    "source_tree_sha256": identity.source_tree_sha256,
                }.items()
            ):
                raise RuntimeError(f"checkpoint run identity mismatch: {path}")
        return QueryRetrieval(query.query_id, memberships, start, end, drift, (), lineage)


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
        retrieved_rows: list[QueryRetrieval] = []
        for query in self.config.queries:
            checkpoint = self.checkpoint_store.load(query) if self.checkpoint_store else None
            if checkpoint is None and self.client is None:
                raise RuntimeError("uncached query execution requires a GitHub client")
            query_result = checkpoint if checkpoint is not None else self._run_query(query)
            if checkpoint is None and self.checkpoint_store is not None:
                self.checkpoint_store.save(query_result)
            retrieved_rows.append(query_result)
        retrieved_queries = tuple(retrieved_rows)
        if (
            self.checkpoint_store is not None
            and self.checkpoint_store.run_identity is not None
            and all(query.complete for query in retrieved_queries)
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
            diagnostic = self._fetch_partition(
                query, None, preserve_memberships=True, phase="diagnostic"
            )
            lineage.extend(diagnostic.receipt_lineage)
            if diagnostic.snapshot.total_count <= self.config.result_cap:
                leaves.append(
                    replace(
                        diagnostic,
                        receipt_lineage=tuple(
                            replace(
                                link,
                                role=(
                                    "DIAGNOSTIC_START_SELECTED"
                                    if link.role == "DIAGNOSTIC"
                                    else link.role
                                ),
                                phase="start",
                            )
                            for link in diagnostic.receipt_lineage
                        ),
                    )
                )
                lineage = list(leaves[-1].receipt_lineage)
            else:
                initial = SizePartition(
                    self.config.minimum_file_size, self.config.maximum_file_size
                )
                self._walk_partition(query, initial, leaves, failures, lineage)
        except GitHubRetrievalError as error:
            failures.append(error.failure)

        end_boundaries: list[SearchBoundarySnapshot] = []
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
            retrieved = self._fetch_partition(
                query, partition, preserve_memberships=True, phase="start"
            )
            lineage.extend(retrieved.receipt_lineage)
        except GitHubRetrievalError as error:
            failures.append(error.failure)
            return
        decision = partition_action(
            PartitionObservation(partition, retrieved.snapshot.total_count, False),
            result_cap=self.config.result_cap,
            maximum_retries=self.config.maximum_retries,
        )
        if decision.action is PartitionAction.RETRIEVE_ALL_PAGES:
            leaves.append(retrieved)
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
        assert self.client is not None
        partition_id = _partition_id(query.query_id, partition)
        search_query = query.query if partition is None else f"{query.query} {partition.qualifier}"
        first: Mapping[str, Any] | None = None
        lineage: list[ReceiptLink] = []
        for semantic_attempt in range(self.config.maximum_retries + 1):
            response = self.client.get_json(
                self.config.endpoint,
                {"q": search_query, "per_page": self.config.per_page, "page": 1},
                query_id=query.query_id,
                partition_id=partition_id,
                page=1,
            )
            first = response.payload
            final_incomplete = first.get("incomplete_results") is True
            lineage.extend(
                _receipt_links(
                    response,
                    query=query,
                    partition_id=partition_id,
                    page=1,
                    phase=phase,
                    semantic_attempt=semantic_attempt,
                    selected=not final_incomplete,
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

        if total_count > self.config.result_cap:
            items = _items(first, query.query_id, partition_id, 1)
            keys = _blob_keys(items, query.query_id, partition_id, 1)
            return _PartitionRetrieval(
                SearchBoundarySnapshot(partition_id, total_count, keys), (), tuple(lineage)
            )

        expected_pages = max(1, (total_count + self.config.per_page - 1) // self.config.per_page)
        page_payloads = [first]
        for page in range(2, expected_pages + 1):
            page_response = self.client.get_json(
                self.config.endpoint,
                {"q": search_query, "per_page": self.config.per_page, "page": page},
                query_id=query.query_id,
                partition_id=partition_id,
                page=page,
            )
            page_payloads.append(page_response.payload)
            lineage.extend(
                _receipt_links(
                    page_response,
                    query=query,
                    partition_id=partition_id,
                    page=page,
                    phase=phase,
                    semantic_attempt=0,
                    selected=True,
                )
            )
        all_items: list[Mapping[str, Any]] = []
        for page, payload in enumerate(page_payloads, start=1):
            if payload.get("incomplete_results") is True:
                raise GitHubRetrievalError(
                    RetrievalFailure(
                        RetrievalFailureKind.INCOMPLETE_RESULTS,
                        query.query_id,
                        partition_id,
                        page,
                        "paginated response has incomplete_results=true",
                    )
                )
            if payload.get("total_count") != total_count:
                raise GitHubRetrievalError(
                    RetrievalFailure(
                        RetrievalFailureKind.SOURCE_DRIFT,
                        query.query_id,
                        partition_id,
                        page,
                        "total_count changed during pagination",
                    )
                )
            all_items.extend(_items(payload, query.query_id, partition_id, page))
        receipt = PaginationReceipt(
            total_count,
            self.config.per_page,
            self.config.result_cap,
            tuple(range(1, expected_pages + 1)),
            len(all_items),
        )
        if receipt.state is not PaginationCompleteness.COMPLETE:
            raise GitHubRetrievalError(
                RetrievalFailure(
                    RetrievalFailureKind.PAGINATION,
                    query.query_id,
                    partition_id,
                    None,
                    f"pagination state {receipt.state}",
                )
            )
        keys = _blob_keys(all_items, query.query_id, partition_id, None)
        if len(keys) != total_count:
            raise GitHubRetrievalError(
                RetrievalFailure(
                    RetrievalFailureKind.PAGINATION,
                    query.query_id,
                    partition_id,
                    None,
                    "unique blob-key count differs from total_count",
                )
            )
        memberships = (
            _recall_memberships(all_items, query, partition_id)
            if preserve_memberships
            else ()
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
    phase: str,
    semantic_attempt: int,
    selected: bool,
) -> tuple[ReceiptLink, ...]:
    links: list[ReceiptLink] = []
    for position, (record_id, body_sha256, transport_attempt) in enumerate(response.attempts):
        is_final_transport = position == len(response.attempts) - 1
        if not is_final_transport:
            role = "TRANSPORT_RETRY"
        elif not selected:
            role = "SEMANTIC_RETRY_REJECTED"
        elif page > 1:
            role = "PAGE_SELECTED"
        elif phase == "end":
            role = "END_SELECTED"
        elif phase == "diagnostic":
            role = "DIAGNOSTIC"
        else:
            role = "START_SELECTED"
        links.append(
            ReceiptLink(
                record_id=record_id,
                body_sha256=body_sha256,
                query_id=query.query_id,
                partition_id=partition_id,
                page=page,
                role=role,
                phase=phase,
                semantic_attempt=semantic_attempt,
                transport_attempt=transport_attempt,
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
