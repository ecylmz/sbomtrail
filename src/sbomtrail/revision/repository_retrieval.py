"""Auditable GitHub repository canonicalization and pinned-tip retrieval."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import httpx
import polars as pl

from sbomtrail.identity import normalize_github_repository
from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.github_discovery import ImmutableResponseCache
from sbomtrail.revision.repository import CanonicalRepositorySnapshot, snapshot_from_github_metadata

_QUERY = """query RepositorySnapshot($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    id
    databaseId
    url
    isFork
    isArchived
    isDisabled
    visibility
    defaultBranchRef { name target { oid } }
  }
}"""
_QUERY_SHA256 = hashlib.sha256(_QUERY.encode()).hexdigest()
_ACCEPT = "application/vnd.github+json"
_RETRYABLE = frozenset({429, 500, 502, 503, 504})


@dataclass(frozen=True)
class RepositorySnapshotRecord:
    requested_identity: str
    normalized_requested_identity: str
    canonical_repository: str | None
    github_node_id: str | None
    github_database_id: int | None
    html_url: str | None
    default_branch: str | None
    pinned_default_tip_sha: str | None
    redirect_alias_status: str
    state: str
    reason_code: str
    source_response_record_id: str


@dataclass(frozen=True)
class RepositorySourceMembership:
    source_id: str
    source_record_id: str
    requested_identity: str
    normalized_requested_identity: str


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _canonical_json(value: object) -> bytes:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return (text + "\n").encode()


def _write_immutable(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        if path.read_bytes() != content:
            raise RuntimeError(f"immutable snapshot collision: {path}") from None
        return
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


class GitHubRepositorySnapshotClient:
    """Rate-aware GraphQL repository snapshot client with immutable capture."""

    def __init__(
        self,
        *,
        token: str,
        api_version: str,
        cache: ImmutableResponseCache,
        retry_schedule_seconds: Sequence[int] = (1, 2, 4, 8, 16),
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
                "User-Agent": "sbomtrail-revision-repository-snapshot",
            },
            timeout=30.0,
        )

    def __enter__(self) -> GitHubRepositorySnapshotClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def retrieve(self, requested_identity: str) -> RepositorySnapshotRecord:
        normalized = normalize_github_repository(requested_identity)
        owner, name = normalized.split("/", 1)
        payload = {"query": _QUERY, "variables": {"owner": owner, "name": name}}
        last_response: httpx.Response | None = None
        record_id = ""
        for attempt in range(len(self.retry_schedule_seconds) + 1):
            started = self._now()
            try:
                response = self._client.post("/graphql", json=payload)
            except httpx.TransportError:
                if attempt < len(self.retry_schedule_seconds):
                    self._sleep(float(self.retry_schedule_seconds[attempt]))
                    continue
                return _indeterminate(requested_identity, normalized, "TRANSPORT_FAILURE", "")
            completed = self._now()
            record_id, _body_sha256 = self.cache.store(
                method="POST",
                url=str(response.request.url.copy_with(query=None)),
                request_parameters={
                    "owner": owner,
                    "name": name,
                    "graphql_query_sha256": _QUERY_SHA256,
                },
                api_version=self.api_version,
                started_at=started,
                completed_at=completed,
                response=response,
            )
            last_response = response
            if not _retryable(response):
                break
            if attempt < len(self.retry_schedule_seconds):
                self._sleep(_retry_delay(response, self.retry_schedule_seconds[attempt], self._now))
        assert last_response is not None
        if last_response.status_code != 200:
            return _indeterminate(
                requested_identity,
                normalized,
                f"GITHUB_HTTP_{last_response.status_code}",
                record_id,
            )
        try:
            body = last_response.json()
        except ValueError:
            return _indeterminate(requested_identity, normalized, "INVALID_JSON", record_id)
        if not isinstance(body, dict):
            return _indeterminate(requested_identity, normalized, "INVALID_RESPONSE", record_id)
        data = body.get("data")
        repository = data.get("repository") if isinstance(data, dict) else None
        if not isinstance(repository, dict):
            reason = "REPOSITORY_UNAVAILABLE"
            if body.get("errors"):
                reason = "GRAPHQL_REPOSITORY_ERROR"
            return _indeterminate(requested_identity, normalized, reason, record_id)
        metadata, tip = _metadata_and_tip(repository)
        snapshot = snapshot_from_github_metadata(
            requested_identity, metadata, pinned_default_tip_sha=tip
        )
        return _record(snapshot, record_id)


def _retryable(response: httpx.Response) -> bool:
    return response.status_code in _RETRYABLE or (
        response.status_code == 403
        and (
            "retry-after" in response.headers
            or response.headers.get("x-ratelimit-remaining") == "0"
        )
    )


def _retry_delay(
    response: httpx.Response, fallback: int, now: Callable[[], datetime]
) -> float:
    retry_after = response.headers.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            pass
    reset = response.headers.get("x-ratelimit-reset")
    if reset:
        try:
            return max(0.0, float(reset) - now().timestamp())
        except ValueError:
            pass
    return float(fallback)


def _metadata_and_tip(repository: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    branch = repository.get("defaultBranchRef")
    target = branch.get("target") if isinstance(branch, dict) else None
    tip = target.get("oid") if isinstance(target, dict) else None
    if tip is not None and (not isinstance(tip, str) or len(tip) != 40):
        raise ValueError("default branch target lacks a 40-character oid")
    return (
        {
            "full_name": repository.get("nameWithOwner"),
            "node_id": repository.get("id"),
            "id": repository.get("databaseId"),
            "html_url": repository.get("url"),
            "default_branch": branch.get("name") if isinstance(branch, dict) else None,
            "fork": repository.get("isFork"),
            "archived": repository.get("isArchived"),
            "disabled": repository.get("isDisabled"),
        },
        tip,
    )


def _record(snapshot: CanonicalRepositorySnapshot, record_id: str) -> RepositorySnapshotRecord:
    scientific_fields = {
        key: value
        for key, value in asdict(snapshot).items()
        if key not in {"state", "reason_code"}
    }
    return RepositorySnapshotRecord(
        **scientific_fields,
        state=snapshot.state.value,
        reason_code=snapshot.reason_code,
        source_response_record_id=record_id,
    )


def _indeterminate(
    requested: str, normalized: str, reason: str, record_id: str
) -> RepositorySnapshotRecord:
    snapshot = snapshot_from_github_metadata(
        requested, None, pinned_default_tip_sha=None, failure_reason=reason
    )
    assert snapshot.normalized_requested_identity == normalized
    return _record(snapshot, record_id)


class RepositorySnapshotCheckpointStore:
    """Immutable one-requested-identity checkpoints for safe resume."""

    def __init__(self, root: Path, contract_sha256: str) -> None:
        self.root = root
        self.contract_sha256 = contract_sha256

    def save(self, row: RepositorySnapshotRecord) -> None:
        identity_hash = hashlib.sha256(row.normalized_requested_identity.encode()).hexdigest()
        payload = {
            "schema_version": 1,
            "contract_sha256": self.contract_sha256,
            "record": asdict(row),
        }
        _write_immutable(self.root / f"{identity_hash}.json", _canonical_json(payload))

    def load(self, requested_identity: str) -> RepositorySnapshotRecord | None:
        normalized = normalize_github_repository(requested_identity)
        identity_hash = hashlib.sha256(normalized.encode()).hexdigest()
        path = self.root / f"{identity_hash}.json"
        if not path.is_file():
            return None
        payload = json.loads(path.read_text())
        schema_matches = payload.get("schema_version") == 1
        contract_matches = payload.get("contract_sha256") == self.contract_sha256
        if not schema_matches or not contract_matches:
            raise RuntimeError(f"repository checkpoint contract mismatch: {path}")
        row = RepositorySnapshotRecord(**payload["record"])
        if row.normalized_requested_identity != normalized:
            raise RuntimeError(f"repository checkpoint identity mismatch: {path}")
        return row


def retrieve_repository_snapshots(
    identities: Sequence[str],
    client: GitHubRepositorySnapshotClient,
    checkpoints: RepositorySnapshotCheckpointStore,
) -> tuple[RepositorySnapshotRecord, ...]:
    """Retrieve every normalized identity once and checkpoint all states."""

    requested_by_normalized: dict[str, str] = {}
    for identity in identities:
        normalized = normalize_github_repository(identity)
        requested_by_normalized.setdefault(normalized, identity)
    rows: list[RepositorySnapshotRecord] = []
    for normalized in sorted(requested_by_normalized):
        requested = requested_by_normalized[normalized]
        row = checkpoints.load(requested)
        if row is None:
            row = client.retrieve(requested)
            checkpoints.save(row)
        rows.append(row)
    return tuple(rows)


def write_repository_snapshot_output(
    rows: Sequence[RepositorySnapshotRecord],
    destination: Path,
    *,
    contract_sha256: str,
    code_commit: str,
    source_memberships: Sequence[RepositorySourceMembership] = (),
) -> dict[str, str]:
    """Write a stable snapshot table and separate content manifest."""

    if not rows:
        raise ValueError("repository snapshot output cannot be empty")
    destination.mkdir(parents=True, exist_ok=True)
    frame = pl.DataFrame([asdict(row) for row in rows]).sort("normalized_requested_identity")
    parquet_path = destination / "repository_snapshot.parquet"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination, suffix=".parquet", delete=False) as file:
            temporary = Path(file.name)
        frame.write_parquet(temporary, compression="zstd", statistics=True)
        os.replace(temporary, parquet_path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    output_hashes = {parquet_path.name: sha256_file(parquet_path)}
    if source_memberships:
        source_path = destination / "repository_source_membership.parquet"
        source_frame = pl.DataFrame([asdict(row) for row in source_memberships]).sort(
            ["normalized_requested_identity", "source_id", "source_record_id"]
        )
        source_frame.write_parquet(source_path, compression="zstd", statistics=True)
        output_hashes[source_path.name] = sha256_file(source_path)
    manifest = {
        "schema_version": 1,
        "code_commit": code_commit,
        "contract_sha256": contract_sha256,
        "repository_count": len(rows),
        "state_counts": dict(sorted(frame.group_by("state").len().iter_rows())),
        "source_membership_count": len(source_memberships),
        "outputs": output_hashes,
    }
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    atomic_write_text(destination / "manifest.json", text)
    return {
        **output_hashes,
        "manifest.json": hashlib.sha256(text.encode()).hexdigest(),
    }
