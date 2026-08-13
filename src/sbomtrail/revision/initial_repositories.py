"""Disk-bounded materialization of the initial reverse-discovery universe.

The module joins the frozen ready-source boundary to one authenticated static
schema-v4 discovery run.  It never interprets candidate yield or generation
evidence; it only produces the complete pinned repository inventory required
by the reverse-call fixed-point executor.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.identity import normalize_github_repository
from sbomtrail.io import sha256_file
from sbomtrail.revision.discovery import DiscoveryConfig, RecallMembership
from sbomtrail.revision.discovery_run_diagnostics import (
    ValidatedDiscoveryRun,
    validate_discovery_run,
)
from sbomtrail.revision.reverse_composite import (
    CallerAcquisitionBatch,
    PinnedRepository,
    acquire_github_callers,
    git_snapshot_sha256,
)

MINIMUM_FREE_BYTES = 1_500_000_000
DEFAULT_BATCH_SIZE = 10
MATERIALIZER_SOURCE_PATHS = (
    "configs/revision_v1/discovery_queries.yaml",
    "configs/revision_v1/methodology.yaml",
    "scripts/32_revision_initial_repositories.py",
    "src/sbomtrail/config.py",
    "src/sbomtrail/identity.py",
    "src/sbomtrail/io.py",
    "src/sbomtrail/revision/discovery.py",
    "src/sbomtrail/revision/discovery_run_diagnostics.py",
    "src/sbomtrail/revision/github_discovery.py",
    "src/sbomtrail/revision/initial_repositories.py",
    "src/sbomtrail/revision/repository.py",
    "src/sbomtrail/revision/repository_acquisition.py",
    "src/sbomtrail/revision/repository_retrieval.py",
    "src/sbomtrail/revision/reverse_composite.py",
    "uv.lock",
)


class InitialRepositoryError(RuntimeError):
    """The exact initial repository universe cannot be safely published."""


@dataclass(frozen=True, order=True)
class InitialRepositoryRequest:
    github_node_id: str
    requested_repository: str
    ready_canonical_repository: str | None = None
    ready_default_branch: str | None = None
    ready_pinned_tip: str | None = None
    ready_source_response_record_id: str | None = None


@dataclass(frozen=True, order=True)
class IdentityAliasEvidence:
    github_node_id: str
    repository_name: str
    source: str
    query_id: str | None = None
    partition_id: str | None = None
    path: str | None = None
    blob_sha: str | None = None
    source_record_id: str | None = None


@dataclass(frozen=True)
class InitialRepositoryPlan:
    requests: tuple[InitialRepositoryRequest, ...]
    aliases: tuple[IdentityAliasEvidence, ...]
    ready_node_count: int
    static_node_count: int


@dataclass(frozen=True)
class BatchProvenance:
    batch_index: int
    github_node_ids: tuple[str, ...]
    acquisition_provenance_path: str
    acquisition_provenance_sha256: str


class DiskUsage(Protocol):
    @property
    def free(self) -> int: ...


class CallerAcquirer(Protocol):
    def __call__(
        self,
        candidates: tuple[tuple[str, str], ...],
        iteration: int,
        work_root: Path,
        *,
        token: str,
        repository_root: Path,
        methodology_path: Path,
        git_cache_root: Path,
    ) -> CallerAcquisitionBatch: ...


class ReadyAcquirer(Protocol):
    def __call__(
        self,
        requests: tuple[InitialRepositoryRequest, ...],
        batch_index: int,
        work_root: Path,
        *,
        ready_source_snapshot: Path,
        repository_root: Path,
        methodology_path: Path,
        git_cache_root: Path,
    ) -> CallerAcquisitionBatch: ...


class SourceBundleBuilder(Protocol):
    def __call__(self, repository_root: Path) -> Mapping[str, Any]: ...


def _disk_usage(path: Path) -> DiskUsage:
    return shutil.disk_usage(path)


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()


def _source_bundle(repository_root: Path) -> dict[str, Any]:
    from sbomtrail.revision.repository_acquisition import (
        PRIVATE_RESEARCH_WORKSPACE_ROLE,
        capture_code_provenance,
    )

    provenance = capture_code_provenance(
        repository_root,
        MATERIALIZER_SOURCE_PATHS,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
    )
    rows = [
        {"path": item.path, "sha256": item.sha256}
        for item in provenance.executed_source_files
    ]
    return {
        "code_commit": provenance.executing_commit,
        "files": rows,
        "source_bundle_sha256": provenance.executed_source_bundle_sha256,
    }


def _load_ready_rows(path: Path) -> tuple[Mapping[str, str], ...]:
    if path.suffix.lower() == ".parquet":
        table = pq.read_table(path)
        required = {
            "state",
            "github_node_id",
            "requested_identity",
            "canonical_repository",
            "default_branch",
            "pinned_default_tip_sha",
        }
        if not required.issubset(table.column_names):
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        raw_rows = [row for row in table.to_pylist() if row.get("state") == "ELIGIBLE"]
    else:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID") from error
        if (
            not isinstance(payload, dict)
            or set(payload) != {"schema_version", "repositories"}
            or payload.get("schema_version") != 1
            or not isinstance(payload.get("repositories"), list)
        ):
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        json_rows = payload["repositories"]
        raw_rows = []
        for raw in json_rows:
            if not isinstance(raw, dict):
                raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
            state = raw.get("state")
            if not isinstance(state, str) or not state:
                raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_STATE_REQUIRED")
            if state == "ELIGIBLE":
                raw_rows.append(raw)
            elif state not in {"EXCLUDED", "INDETERMINATE"}:
                raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_STATE_INVALID")
    rows: list[Mapping[str, str]] = []
    for raw in raw_rows:
        if not isinstance(raw, dict):
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        node = raw.get("github_node_id")
        requested = raw.get("requested_identity", raw.get("requested_repository"))
        canonical = raw.get("canonical_repository")
        default_branch = raw.get("default_branch")
        tip = raw.get("pinned_default_tip_sha", raw.get("pinned_tip"))
        source_record_id = raw.get("source_response_record_id")
        if not all(
            isinstance(value, str) and value
            for value in (node, requested, canonical, default_branch, tip)
        ) or (source_record_id is not None and not isinstance(source_record_id, str)):
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        assert isinstance(node, str)
        assert isinstance(requested, str)
        assert isinstance(canonical, str)
        assert isinstance(default_branch, str)
        assert isinstance(tip, str)
        if len(tip) != 40 or any(character not in "0123456789abcdefABCDEF" for character in tip):
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        try:
            normalized_requested = normalize_github_repository(requested)
            normalized_canonical = normalize_github_repository(canonical)
        except ValueError as error:
            raise InitialRepositoryError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID") from error
        rows.append(
            {
                "github_node_id": node,
                "requested_identity": normalized_requested,
                "canonical_repository": normalized_canonical,
                "default_branch": default_branch,
                "pinned_tip": tip.lower(),
                "source_response_record_id": source_record_id or "NOT_RECORDED",
            }
        )
    return tuple(rows)


def build_initial_repository_plan(
    ready_source_snapshot: Path,
    static_run: ValidatedDiscoveryRun,
) -> InitialRepositoryPlan:
    """Union ready/static nodes and choose one deterministic requested identity."""
    ready_rows = _load_ready_rows(ready_source_snapshot)
    ready_by_node: dict[str, dict[str, str]] = {}
    aliases: set[IdentityAliasEvidence] = set()
    for row in ready_rows:
        node = row["github_node_id"]
        binding = {
            "canonical_repository": row["canonical_repository"],
            "default_branch": row["default_branch"],
            "pinned_tip": row["pinned_tip"],
            "source_response_record_id": row["source_response_record_id"],
        }
        previous = ready_by_node.get(node)
        if previous is not None and previous != binding:
            raise InitialRepositoryError("READY_SOURCE_NODE_BINDING_CONTRADICTION")
        ready_by_node[node] = binding
        aliases.add(
            IdentityAliasEvidence(
                node,
                row["canonical_repository"],
                "ready_canonical",
                source_record_id=row["source_response_record_id"],
            )
        )
        aliases.add(
            IdentityAliasEvidence(
                node,
                row["requested_identity"],
                "ready_requested",
                source_record_id=row["source_response_record_id"],
            )
        )

    static_by_node: dict[str, set[str]] = {}
    memberships: list[RecallMembership] = []
    for query in static_run.queries:
        memberships.extend(query.memberships)
    for membership in memberships:
        if membership.channel == "reverse_external_coordinate":
            raise InitialRepositoryError("STATIC_QUERY_STAGE_CONTRADICTION")
        if not membership.repository_full_name:
            raise InitialRepositoryError("STATIC_REPOSITORY_IDENTITY_MISSING")
        try:
            name = normalize_github_repository(membership.repository_full_name)
        except ValueError as error:
            raise InitialRepositoryError("STATIC_REPOSITORY_IDENTITY_INVALID") from error
        static_by_node.setdefault(membership.repository_node_id, set()).add(name)
        aliases.add(
            IdentityAliasEvidence(
                membership.repository_node_id,
                name,
                "static_membership",
                membership.query_id,
                membership.partition_id,
                membership.path,
                membership.blob_sha,
                None,
            )
        )

    requests = []
    for node in sorted(set(ready_by_node) | set(static_by_node)):
        ready = ready_by_node.get(node)
        if ready is not None:
            requested = ready["canonical_repository"]
            ready_canonical = ready["canonical_repository"]
            ready_branch = ready["default_branch"]
            ready_tip = ready["pinned_tip"]
            ready_record = ready["source_response_record_id"]
        else:
            names = sorted(static_by_node[node])
            if not names:
                raise InitialRepositoryError("INITIAL_REPOSITORY_IDENTITY_MISSING")
            requested = names[0]
            ready_canonical = None
            ready_branch = None
            ready_tip = None
            ready_record = None
        requests.append(
            InitialRepositoryRequest(
                node,
                requested,
                ready_canonical,
                ready_branch,
                ready_tip,
                ready_record,
            )
        )
    if not requests:
        raise InitialRepositoryError("INITIAL_REPOSITORY_UNIVERSE_EMPTY")
    return InitialRepositoryPlan(
        tuple(requests),
        tuple(sorted(aliases)),
        len(ready_by_node),
        len(static_by_node),
    )


def validate_and_plan(
    *,
    config: DiscoveryConfig,
    cache_root: Path,
    static_run_id: str,
    ready_source_snapshot: Path,
) -> tuple[ValidatedDiscoveryRun, InitialRepositoryPlan]:
    """Authenticate a terminal STATIC_SEARCH_COMPLETE v4 run before planning."""
    validated = validate_discovery_run(
        config=config,
        cache_root=cache_root,
        run_id=static_run_id,
    )
    return validated, build_initial_repository_plan(ready_source_snapshot, validated)


def _run_git(checkout: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(checkout), *arguments],
        check=False,
        capture_output=True,
        text=True,
    )


def validate_full_pinned_repository(repository: PinnedRepository) -> PinnedRepository:
    """Re-run PinnedRepository checks and reject any sparse linked worktree."""
    checked = PinnedRepository(
        repository.canonical_repository,
        repository.github_node_id,
        repository.pinned_tip,
        repository.checkout,
        repository.snapshot_sha256,
    )
    git_pointer = checked.checkout / ".git"
    if not git_pointer.is_file() or git_pointer.is_symlink():
        raise InitialRepositoryError("LINKED_WORKTREE_REQUIRED")
    try:
        pointer_text = git_pointer.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as error:
        raise InitialRepositoryError("LINKED_WORKTREE_REQUIRED") from error
    if not pointer_text.startswith("gitdir: "):
        raise InitialRepositoryError("LINKED_WORKTREE_REQUIRED")
    common = _run_git(checked.checkout, "rev-parse", "--path-format=absolute", "--git-common-dir")
    git_dir = _run_git(checked.checkout, "rev-parse", "--path-format=absolute", "--git-dir")
    if (
        common.returncode != 0
        or git_dir.returncode != 0
        or Path(common.stdout.strip()).resolve() == Path(git_dir.stdout.strip()).resolve()
    ):
        raise InitialRepositoryError("LINKED_WORKTREE_REQUIRED")
    sparse = _run_git(checked.checkout, "config", "--bool", "--get", "core.sparseCheckout")
    sparse_enabled = sparse.returncode == 0 and sparse.stdout.strip() == "true"
    if sparse.returncode not in {0, 1} or sparse_enabled:
        raise InitialRepositoryError("SPARSE_CHECKOUT_PROHIBITED")
    listed = _run_git(checked.checkout, "ls-files", "-t", "-z")
    if listed.returncode != 0:
        raise InitialRepositoryError("WORKTREE_COMPLETENESS_UNVERIFIABLE")
    if any(item.startswith("S ") for item in listed.stdout.split("\0") if item):
        raise InitialRepositoryError("SPARSE_CHECKOUT_PROHIBITED")
    return checked


def _write_once(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = _canonical(value)
    try:
        with path.open("xb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        if path.read_bytes() != content:
            raise InitialRepositoryError(f"IMMUTABLE_EVIDENCE_COLLISION:{path}") from None
    return path


def acquire_frozen_ready_repositories(
    requests: tuple[InitialRepositoryRequest, ...],
    batch_index: int,
    work_root: Path,
    *,
    ready_source_snapshot: Path,
    repository_root: Path,
    methodology_path: Path,
    git_cache_root: Path,
) -> CallerAcquisitionBatch:
    """Acquire ready nodes at their frozen snapshot pins without a live API query."""
    from sbomtrail.revision.repository_acquisition import (
        PRIVATE_RESEARCH_WORKSPACE_ROLE,
        AcquisitionState,
        acquire_repository,
        capture_code_provenance,
        load_local_git_contract,
        request_from_snapshot,
    )

    if not requests or any(request.ready_canonical_repository is None for request in requests):
        raise InitialRepositoryError("READY_FROZEN_REQUEST_INVALID")
    work_root.mkdir(parents=True, exist_ok=False)
    contract = load_local_git_contract(methodology_path)
    provenance = capture_code_provenance(
        repository_root,
        MATERIALIZER_SOURCE_PATHS,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
    )
    source_snapshot_sha256 = sha256_file(ready_source_snapshot)
    repositories: list[PinnedRepository] = []
    records: list[dict[str, Any]] = []
    run_id = f"initial-ready-{batch_index:04d}-{source_snapshot_sha256}"
    for row in sorted(requests):
        request = request_from_snapshot(
            {
                "github_node_id": row.github_node_id,
                "canonical_repository": row.ready_canonical_repository,
                "default_branch": row.ready_default_branch,
                "pinned_default_tip_sha": row.ready_pinned_tip,
            }
        )
        acquired = acquire_repository(
            request,
            cache_root=git_cache_root,
            run_id=run_id,
            contract=contract,
            source_snapshot_sha256=source_snapshot_sha256,
            code_provenance=provenance,
            token=None,
        )
        if (
            acquired.state is not AcquisitionState.COMPLETE
            or acquired.resolved_tip != request.pinned_default_tip_sha
        ):
            raise InitialRepositoryError("READY_FROZEN_GIT_ACQUISITION_INCOMPLETE")
        checkout = (
            git_cache_root
            / "worktrees"
            / f"{acquired.cache_key}-{request.pinned_default_tip_sha}"
        )
        if not checkout.exists():
            checkout.parent.mkdir(parents=True, exist_ok=True)
            completed = subprocess.run(
                [
                    "git",
                    "--git-dir",
                    str(acquired.repository_path),
                    "worktree",
                    "add",
                    "--detach",
                    str(checkout),
                    request.pinned_default_tip_sha,
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if completed.returncode != 0:
                raise InitialRepositoryError("READY_FROZEN_CHECKOUT_INCOMPLETE")
        repository = validate_full_pinned_repository(
            PinnedRepository(
                request.canonical_repository,
                request.github_node_id,
                request.pinned_default_tip_sha,
                checkout,
                git_snapshot_sha256(checkout, request.pinned_default_tip_sha),
            )
        )
        repositories.append(repository)
        copied_manifest = work_root / "git-manifests" / acquired.manifest_path.name
        copied_manifest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with copied_manifest.open("xb") as handle:
                handle.write(acquired.manifest_path.read_bytes())
                handle.flush()
                os.fsync(handle.fileno())
        except FileExistsError as error:
            raise InitialRepositoryError("READY_FROZEN_MANIFEST_COLLISION") from error
        records.append(
            {
                "source_mode": "ready_frozen",
                "github_node_id": row.github_node_id,
                "canonical_repository": request.canonical_repository,
                "default_branch": request.default_branch,
                "pinned_tip": request.pinned_default_tip_sha,
                "source_response_record_id": row.ready_source_response_record_id,
                "snapshot_sha256": repository.snapshot_sha256,
                "acquisition_manifest": {
                    "path": copied_manifest.relative_to(work_root).as_posix(),
                    "sha256": sha256_file(copied_manifest),
                },
            }
        )
    evidence = _write_once(
        work_root / "acquisition_provenance.json",
        {
            "schema_version": 1,
            "state": "COMPLETE",
            "source_mode": "ready_frozen",
            "source_snapshot_sha256": source_snapshot_sha256,
            "code_provenance": provenance.payload(),
            "repository_records": records,
        },
    )
    return CallerAcquisitionBatch(tuple(sorted(repositories)), evidence)


def _batch_provenance(
    batch_root: Path,
    batch_index: int,
    sources: Sequence[tuple[str, tuple[str, ...], Path]],
) -> Path:
    return _write_once(
        batch_root / "batch-acquisition-provenance.json",
        {
            "schema_version": 1,
            "state": "COMPLETE",
            "batch_index": batch_index,
            "sources": [
                {
                    "source_mode": mode,
                    "github_node_ids": list(nodes),
                    "acquisition_provenance": {
                        "path": evidence.relative_to(batch_root).as_posix(),
                        "sha256": sha256_file(evidence),
                    },
                }
                for mode, nodes, evidence in sources
            ],
        },
    )


def _assert_disk_floor(
    path: Path,
    minimum_free_bytes: int,
    disk_usage: Callable[[Path], DiskUsage],
) -> int:
    validate_minimum_free_bytes(minimum_free_bytes)
    free = int(disk_usage(path).free)
    if free < minimum_free_bytes:
        raise InitialRepositoryError(
            f"INSUFFICIENT_FREE_DISK:{free}<{minimum_free_bytes}"
        )
    return free


def validate_minimum_free_bytes(minimum_free_bytes: int) -> None:
    """Reject any operational plan that weakens the frozen disk safety floor."""
    if minimum_free_bytes < MINIMUM_FREE_BYTES:
        raise InitialRepositoryError("DISK_FLOOR_BELOW_FROZEN_MINIMUM")


def _chunks(
    requests: Sequence[InitialRepositoryRequest], batch_size: int
) -> tuple[tuple[InitialRepositoryRequest, ...], ...]:
    if batch_size < 1 or batch_size > 50:
        raise InitialRepositoryError("BATCH_SIZE_OUT_OF_RANGE")
    return tuple(
        tuple(requests[offset : offset + batch_size])
        for offset in range(0, len(requests), batch_size)
    )


def planned_batch_count(request_count: int, batch_size: int) -> int:
    """Validate the bounded batch contract and return its deterministic count."""
    if request_count < 0:
        raise InitialRepositoryError("REQUEST_COUNT_INVALID")
    if batch_size < 1 or batch_size > 50:
        raise InitialRepositoryError("BATCH_SIZE_OUT_OF_RANGE")
    return (request_count + batch_size - 1) // batch_size


def _inventory_payload(repositories: Sequence[PinnedRepository]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "repositories": [
            {
                "canonical_repository": row.canonical_repository,
                "github_node_id": row.github_node_id,
                "pinned_tip": row.pinned_tip,
                "checkout": str(row.checkout),
                "snapshot_sha256": row.snapshot_sha256,
            }
            for row in sorted(repositories)
        ],
    }


def build_publication_bytes(
    *,
    repositories: Sequence[PinnedRepository],
    plan: InitialRepositoryPlan,
    static_run: ValidatedDiscoveryRun,
    static_run_id: str,
    ready_source_snapshot: Path,
    batches: Sequence[BatchProvenance],
    source_bundle: Mapping[str, Any],
    batch_size: int,
    minimum_free_bytes: int,
) -> tuple[bytes, bytes]:
    """Build deterministic schema-1 inventory and its provenance sidecar."""
    inventory = _inventory_payload(repositories)
    inventory_bytes = _canonical(inventory)
    manifest = {
        "schema_version": 1,
        "state": "COMPLETE",
        "static_run": {
            "run_id": static_run_id,
            "run_manifest_sha256": static_run.run_manifest_sha256,
            "config_sha256": static_run.identity.config_sha256,
            "source_tree_sha256": static_run.identity.source_tree_sha256,
        },
        "ready_source_snapshot": {
            "path": str(ready_source_snapshot),
            "sha256": sha256_file(ready_source_snapshot),
        },
        "batch_acquisitions": [asdict(row) for row in batches],
        "source_bundle": dict(source_bundle),
        "operational_contract": {
            "batch_size": batch_size,
            "minimum_free_bytes": minimum_free_bytes,
            "full_linked_worktrees_required": True,
            "sparse_checkout_allowed": False,
        },
        "counts": {
            "ready_node_count": plan.ready_node_count,
            "static_node_count": plan.static_node_count,
            "required_union_node_count": len(plan.requests),
            "published_repository_count": len(repositories),
            "alias_evidence_row_count": len(plan.aliases),
            "batch_count": len(batches),
        },
        "alias_rows": [asdict(row) for row in plan.aliases],
        "initial_repositories_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
    }
    return inventory_bytes, _canonical(manifest)


def materialize_initial_repositories(
    *,
    plan: InitialRepositoryPlan,
    static_run: ValidatedDiscoveryRun,
    static_run_id: str,
    ready_source_snapshot: Path,
    output_directory: Path,
    work_root: Path,
    token: str,
    repository_root: Path,
    methodology_path: Path,
    git_cache_root: Path,
    batch_size: int = DEFAULT_BATCH_SIZE,
    minimum_free_bytes: int = MINIMUM_FREE_BYTES,
    acquirer: CallerAcquirer = acquire_github_callers,
    ready_acquirer: ReadyAcquirer = acquire_frozen_ready_repositories,
    disk_usage: Callable[[Path], DiskUsage] = _disk_usage,
    source_bundle_builder: SourceBundleBuilder = _source_bundle,
) -> Path:
    """Acquire in bounded batches and atomically publish only exact coverage."""
    if output_directory.exists() or output_directory.is_symlink():
        raise InitialRepositoryError("IMMUTABLE_OUTPUT_ALREADY_EXISTS")
    live_static_required = any(
        request.ready_canonical_repository is None for request in plan.requests
    )
    if live_static_required and not token:
        raise InitialRepositoryError("GITHUB_TOKEN_REQUIRED")
    if not git_cache_root.is_dir():
        raise InitialRepositoryError("GIT_CACHE_ROOT_UNAVAILABLE")
    if work_root.exists() or work_root.is_symlink():
        raise InitialRepositoryError("IMMUTABLE_WORK_ROOT_ALREADY_EXISTS")

    repositories: list[PinnedRepository] = []
    batch_provenance: list[BatchProvenance] = []
    chunks = _chunks(plan.requests, batch_size)
    work_root.mkdir(parents=True)
    for batch_index, requests in enumerate(chunks, start=1):
        batch_root = work_root / f"batch-{batch_index:04d}"
        ready_requests = tuple(
            request for request in requests if request.ready_canonical_repository is not None
        )
        static_requests = tuple(
            request for request in requests if request.ready_canonical_repository is None
        )
        acquired_rows: list[PinnedRepository] = []
        provenance_sources: list[tuple[str, tuple[str, ...], Path]] = []
        if ready_requests:
            _assert_disk_floor(git_cache_root, minimum_free_bytes, disk_usage)
            ready_batch = ready_acquirer(
                ready_requests,
                batch_index,
                batch_root / "ready-frozen",
                ready_source_snapshot=ready_source_snapshot,
                repository_root=repository_root,
                methodology_path=methodology_path,
                git_cache_root=git_cache_root,
            )
            acquired_rows.extend(ready_batch.repositories)
            provenance_sources.append(
                (
                    "ready_frozen",
                    tuple(sorted(request.github_node_id for request in ready_requests)),
                    ready_batch.evidence_manifest,
                )
            )
        if static_requests:
            _assert_disk_floor(git_cache_root, minimum_free_bytes, disk_usage)
            candidates = tuple(
                (request.github_node_id, request.requested_repository)
                for request in static_requests
            )
            static_batch = acquirer(
                candidates,
                batch_index,
                batch_root / "static-live-canonicalized",
                token=token,
                repository_root=repository_root,
                methodology_path=methodology_path,
                git_cache_root=git_cache_root,
            )
            acquired_rows.extend(static_batch.repositories)
            provenance_sources.append(
                (
                    "static_live_canonicalized",
                    tuple(sorted(request.github_node_id for request in static_requests)),
                    static_batch.evidence_manifest,
                )
            )
        expected_nodes = {request.github_node_id for request in requests}
        for _mode, _nodes, evidence in provenance_sources:
            if not evidence.is_file():
                raise InitialRepositoryError("BATCH_ACQUISITION_PROVENANCE_MISSING")
            try:
                evidence.relative_to(batch_root)
            except ValueError as error:
                raise InitialRepositoryError(
                    "BATCH_ACQUISITION_PROVENANCE_ESCAPES_ROOT"
                ) from error
        verified = tuple(validate_full_pinned_repository(row) for row in acquired_rows)
        observed_nodes = [row.github_node_id for row in verified]
        if len(observed_nodes) != len(set(observed_nodes)) or set(observed_nodes) != expected_nodes:
            raise InitialRepositoryError("BATCH_NODE_COVERAGE_MISMATCH")
        request_by_node = {request.github_node_id: request for request in requests}
        for row in verified:
            request = request_by_node[row.github_node_id]
            if request.ready_canonical_repository is not None and (
                normalize_github_repository(row.canonical_repository)
                != request.ready_canonical_repository
                or row.pinned_tip != request.ready_pinned_tip
            ):
                raise InitialRepositoryError("READY_SOURCE_REPOSITORY_BINDING_MISMATCH")
        repositories.extend(verified)
        aggregate_provenance = _batch_provenance(
            batch_root,
            batch_index,
            tuple(provenance_sources),
        )
        batch_provenance.append(
            BatchProvenance(
                batch_index,
                tuple(sorted(expected_nodes)),
                aggregate_provenance.relative_to(work_root).as_posix(),
                sha256_file(aggregate_provenance),
            )
        )

    required_nodes = {request.github_node_id for request in plan.requests}
    observed_nodes = [row.github_node_id for row in repositories]
    if len(observed_nodes) != len(set(observed_nodes)) or set(observed_nodes) != required_nodes:
        raise InitialRepositoryError("INITIAL_REPOSITORY_UNIVERSE_MISMATCH")
    source_bundle = source_bundle_builder(repository_root)
    inventory_bytes, manifest_bytes = build_publication_bytes(
        repositories=repositories,
        plan=plan,
        static_run=static_run,
        static_run_id=static_run_id,
        ready_source_snapshot=ready_source_snapshot,
        batches=batch_provenance,
        source_bundle=source_bundle,
        batch_size=batch_size,
        minimum_free_bytes=minimum_free_bytes,
    )

    output_directory.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{output_directory.name}.", dir=output_directory.parent)
    )
    try:
        for name, content in (
            ("initial-repositories.json", inventory_bytes),
            ("initial-repositories.manifest.json", manifest_bytes),
        ):
            path = staging / name
            with path.open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
        os.replace(staging, output_directory)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return output_directory / "initial-repositories.json"
