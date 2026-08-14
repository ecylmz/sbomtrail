"""Pinned structural reverse-call discovery and fixed-point authentication.

This module never performs network access.  It derives external coordinates
from pinned checkouts, freezes dynamic query manifests, and authenticates the
alternating static-search / acquisition / structural-resolution chain.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

import httpx
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import yaml

from sbomtrail.identity import normalize_github_repository
from sbomtrail.revision.candidate_identity import (
    CANDIDATE_IDENTITY_SCHEMA,
    candidate_identity_table,
)
from sbomtrail.revision.discovery import DiscoveryConfig, QueryDefinition
from sbomtrail.revision.github_discovery import DISCOVERY_SOURCE_PATHS, QueryRetrieval
from sbomtrail.revision.indirect_workflow import (
    ExternalWorkflowSource,
    IndirectWorkflowDecision,
    InvocationChain,
    StaticWorkflowResolver,
)
from sbomtrail.revision.invocation import Decision

_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CoordinateKind(StrEnum):
    REUSABLE_WORKFLOW = "reusable_workflow"
    COMPOSITE_ACTION = "composite_action"


@dataclass(frozen=True, order=True)
class PinnedRepository:
    canonical_repository: str
    github_node_id: str
    pinned_tip: str
    checkout: Path
    snapshot_sha256: str

    def __post_init__(self) -> None:
        parts = self.canonical_repository.split("/")
        if len(parts) != 2 or any(not part.strip() for part in parts):
            raise ValueError("canonical repository must be owner/name")
        if not self.github_node_id or not _SHA1.fullmatch(self.pinned_tip):
            raise ValueError("pinned repository lacks node identity or exact tip")
        if not _SHA256.fullmatch(self.snapshot_sha256):
            raise ValueError("pinned repository snapshot hash is invalid")
        if not self.checkout.is_dir() or self.checkout.is_symlink():
            raise ValueError("pinned repository checkout is unavailable")
        _verify_pinned_checkout(self)


def git_snapshot_sha256(checkout: Path, pinned_tip: str) -> str:
    """Hash the exact recursive Git tree inventory at ``pinned_tip``."""
    completed = subprocess.run(
        ["git", "-C", str(checkout), "ls-tree", "-r", "-z", pinned_tip],
        check=False,
        capture_output=True,
    )
    if completed.returncode != 0:
        raise ValueError("pinned repository tree cannot be enumerated")
    return hashlib.sha256(completed.stdout).hexdigest()


def _git_text(checkout: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(checkout), *arguments],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise ValueError(f"pinned repository Git verification failed: {arguments[0]}")
    return completed.stdout.strip()


def _verify_pinned_checkout(repository: PinnedRepository) -> None:
    if _git_text(repository.checkout, "rev-parse", "--is-inside-work-tree") != "true":
        raise ValueError("pinned repository checkout is not a Git worktree")
    resolved = _git_text(repository.checkout, "rev-parse", f"{repository.pinned_tip}^{{commit}}")
    head = _git_text(repository.checkout, "rev-parse", "HEAD")
    if resolved.lower() != repository.pinned_tip or head.lower() != repository.pinned_tip:
        raise ValueError("pinned repository checkout does not match exact tip")
    if _git_text(
        repository.checkout,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignored=matching",
    ):
        raise ValueError("pinned repository checkout has non-snapshot content")
    if (
        git_snapshot_sha256(repository.checkout, repository.pinned_tip)
        != repository.snapshot_sha256
    ):
        raise ValueError("pinned repository snapshot binding mismatch")


@dataclass(frozen=True, order=True)
class VerifiedCoordinate:
    kind: CoordinateKind
    owner: str
    repository: str
    path: str
    github_node_id: str
    pinned_tip: str
    evidence_path: str
    evidence_blob_sha256: str
    invocation_chains: tuple[str, ...]
    config_sha256: str
    source_tree_sha256: str
    derivation_reason: str

    def __post_init__(self) -> None:
        if any(not item.strip() for item in (self.owner, self.repository, self.github_node_id)):
            raise ValueError("coordinate repository identity is incomplete")
        if "/" in self.owner or "/" in self.repository:
            raise ValueError("coordinate repository identity is malformed")
        path = PurePosixPath(self.path)
        evidence = PurePosixPath(self.evidence_path)
        if (
            path.is_absolute()
            or ".." in path.parts
            or evidence.is_absolute()
            or ".." in evidence.parts
        ):
            raise ValueError("coordinate path is unsafe")
        if not self.evidence_path or not self.invocation_chains or not self.derivation_reason:
            raise ValueError("coordinate evidence is incomplete")
        if not _SHA1.fullmatch(self.pinned_tip):
            raise ValueError("coordinate pinned tip is invalid")
        for digest in (
            self.evidence_blob_sha256,
            self.config_sha256,
            self.source_tree_sha256,
        ):
            if not _SHA256.fullmatch(digest):
                raise ValueError("coordinate provenance hash is invalid")

    @property
    def canonical_value(self) -> str:
        base = f"{self.owner}/{self.repository}"
        return f"{base}/{self.path}" if self.path else base

    @property
    def coordinate_key(self) -> tuple[str, str]:
        return self.kind.value, self.canonical_value.lower()

    def literal_query(self, extension_family: str) -> str:
        if extension_family not in {"yml", "yaml"}:
            raise ValueError("unsupported workflow extension family")
        return (
            f'"uses:{self.canonical_value}@" '
            f"path:/.github/workflows/*.{extension_family}"
        )

    @property
    def query_id(self) -> str:
        digest = _hash({"kind": self.kind.value, "coordinate": self.canonical_value.lower()})
        return f"reverse_{self.kind.value}_{digest}"


@dataclass(frozen=True)
class CoordinateDerivation:
    coordinates: tuple[VerifiedCoordinate, ...]
    unresolved: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return not self.unresolved


@dataclass(frozen=True)
class CallerVerification:
    repository_node_id: str
    workflow_path: str
    coordinate_key: tuple[str, str]
    evidence_blob_sha256: str
    invocation_chains: tuple[str, ...]


@dataclass(frozen=True)
class CallerVerificationResult:
    verified: tuple[CallerVerification, ...]
    unresolved: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return not self.unresolved


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _load_yaml(path: Path) -> Mapping[str, Any] | None:
    try:
        value = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    return _mapping(value) if isinstance(value, dict) else None


def _uses_values(value: object) -> tuple[str, ...]:
    rows: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "uses" and isinstance(item, str):
                rows.append(item)
            rows.extend(_uses_values(item))
    elif isinstance(value, list):
        for item in value:
            rows.extend(_uses_values(item))
    return tuple(rows)


def _has_workflow_call(document: Mapping[str, Any]) -> bool:
    triggers = document.get("on")
    if isinstance(triggers, str):
        return triggers == "workflow_call"
    if isinstance(triggers, list):
        return any(item == "workflow_call" for item in triggers)
    return isinstance(triggers, dict) and "workflow_call" in triggers


def _chain_text(chain: InvocationChain) -> str:
    return json.dumps(
        {
            "nodes": [{"kind": node.kind.value, "locator": node.locator} for node in chain.nodes],
            "leaf": asdict(chain.leaf),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _coordinate(
    repository: PinnedRepository,
    *,
    kind: CoordinateKind,
    coordinate_path: str,
    evidence_path: Path,
    decision: IndirectWorkflowDecision,
    config_sha256: str,
    source_tree_sha256: str,
) -> VerifiedCoordinate:
    owner, name = repository.canonical_repository.split("/", 1)
    relative = evidence_path.relative_to(repository.checkout).as_posix()
    return VerifiedCoordinate(
        kind,
        owner,
        name,
        coordinate_path,
        repository.github_node_id,
        repository.pinned_tip,
        relative,
        _file_hash(evidence_path),
        tuple(sorted(_chain_text(chain) for chain in decision.chains)),
        config_sha256,
        source_tree_sha256,
        decision.reason_code,
    )


def derive_verified_coordinates(
    repositories: Sequence[PinnedRepository],
    *,
    resolver: StaticWorkflowResolver,
    config_sha256: str,
    source_tree_sha256: str,
) -> CoordinateDerivation:
    """Derive reusable-workflow and root/nested composite coordinates."""
    if not _SHA256.fullmatch(config_sha256) or not _SHA256.fullmatch(source_tree_sha256):
        raise ValueError("coordinate derivation provenance hashes are invalid")
    coordinates: dict[tuple[str, str], VerifiedCoordinate] = {}
    unresolved: list[str] = []
    for repository in sorted(repositories):
        workflow_root = repository.checkout / ".github" / "workflows"
        workflow_paths = (
            sorted(
                path
                for path in workflow_root.rglob("*")
                if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}
            )
            if workflow_root.is_dir()
            else []
        )
        for path in workflow_paths:
            relative = path.relative_to(repository.checkout).as_posix()
            document = _load_yaml(path)
            if document is None or not _has_workflow_call(document):
                continue
            decision = resolver.resolve(repository.checkout, relative)
            if decision.decision is Decision.INDETERMINATE or decision.unresolved:
                unresolved.extend(
                    f"{repository.canonical_repository}:{relative}:{reason}"
                    for reason in decision.unresolved
                )
                continue
            if decision.decision is Decision.POSITIVE:
                row = _coordinate(
                    repository,
                    kind=CoordinateKind.REUSABLE_WORKFLOW,
                    coordinate_path=relative,
                    evidence_path=path,
                    decision=decision,
                    config_sha256=config_sha256,
                    source_tree_sha256=source_tree_sha256,
                )
                coordinates[row.coordinate_key] = row

        action_paths = sorted(
            path for path in repository.checkout.rglob("action.y*ml") if path.is_file()
        )
        by_directory: dict[str, list[Path]] = {}
        for path in action_paths:
            document = _load_yaml(path)
            runs = _mapping(document.get("runs")) if document else {}
            if runs.get("using") != "composite":
                continue
            directory = path.parent.relative_to(repository.checkout).as_posix()
            coordinate_path = "" if directory == "." else directory
            by_directory.setdefault(coordinate_path, []).append(path)
        for coordinate_path, evidence_paths in sorted(by_directory.items()):
            if len(evidence_paths) != 1:
                unresolved.append(
                    f"{repository.canonical_repository}:{coordinate_path}:"
                    "MULTIPLE_COMPOSITE_DEFINITIONS"
                )
                continue
            path = evidence_paths[0]
            relative = path.relative_to(repository.checkout).as_posix()
            decision = resolver.resolve_composite(repository.checkout, relative)
            if decision.decision is Decision.INDETERMINATE or decision.unresolved:
                unresolved.extend(
                    f"{repository.canonical_repository}:{relative}:{reason}"
                    for reason in decision.unresolved
                )
                continue
            if decision.decision is Decision.POSITIVE:
                row = _coordinate(
                    repository,
                    kind=CoordinateKind.COMPOSITE_ACTION,
                    coordinate_path=coordinate_path,
                    evidence_path=path,
                    decision=decision,
                    config_sha256=config_sha256,
                    source_tree_sha256=source_tree_sha256,
                )
                coordinates[row.coordinate_key] = row
    return CoordinateDerivation(tuple(sorted(coordinates.values())), tuple(sorted(set(unresolved))))


def verify_literal_reverse_callers(
    repositories: Sequence[PinnedRepository],
    coordinates: Sequence[VerifiedCoordinate],
    *,
    resolver: StaticWorkflowResolver,
) -> CallerVerificationResult:
    """Require an exact literal caller and a complete qualifying invocation chain."""
    verified: list[CallerVerification] = []
    unresolved: list[str] = []
    by_literal = {
        f"uses:{coordinate.canonical_value.lower()}@": coordinate for coordinate in coordinates
    }
    for repository in sorted(repositories):
        workflow_root = repository.checkout / ".github" / "workflows"
        if not workflow_root.is_dir():
            unresolved.append(f"{repository.canonical_repository}:WORKFLOW_ROOT_UNAVAILABLE")
            continue
        paths = sorted(
            item
            for item in workflow_root.rglob("*")
            if item.is_file() and item.suffix.lower() in {".yml", ".yaml"}
        )
        for path in paths:
            relative = path.relative_to(repository.checkout).as_posix()
            document = _load_yaml(path)
            if document is None:
                unresolved.append(f"{repository.canonical_repository}:{relative}:UNPARSEABLE")
                continue
            uses_values = tuple(value.lower() for value in _uses_values(document))
            matched = [
                coordinate
                for literal, coordinate in by_literal.items()
                if any(value.startswith(literal.removeprefix("uses:")) for value in uses_values)
            ]
            if not matched:
                continue
            decision = resolver.resolve(repository.checkout, relative)
            if decision.decision is not Decision.POSITIVE or decision.unresolved:
                reasons = decision.unresolved or (decision.reason_code,)
                unresolved.extend(
                    f"{repository.canonical_repository}:{relative}:{reason}" for reason in reasons
                )
                continue
            for coordinate in matched:
                prefix = f"{coordinate.canonical_value.lower()}@"
                matching_chains = tuple(
                    chain
                    for chain in decision.chains
                    if any(node.locator.lower().startswith(prefix) for node in chain.nodes)
                )
                if not matching_chains:
                    unresolved.append(
                        f"{repository.canonical_repository}:{relative}:"
                        f"TARGET_CHAIN_NOT_RESOLVED:{coordinate.canonical_value}"
                    )
                    continue
                chains = tuple(sorted(_chain_text(chain) for chain in matching_chains))
                verified.append(
                    CallerVerification(
                        repository.github_node_id,
                        relative,
                        coordinate.coordinate_key,
                        _file_hash(path),
                        chains,
                    )
                )
    return CallerVerificationResult(
        tuple(
            sorted(
                verified,
                key=lambda row: (
                    row.repository_node_id,
                    row.workflow_path,
                    row.coordinate_key,
                ),
            )
        ),
        tuple(sorted(set(unresolved))),
    )


def dynamic_query_manifest(
    coordinates: Sequence[VerifiedCoordinate],
) -> tuple[dict[str, str], ...]:
    ordered = tuple(sorted(coordinates))
    coordinate_keys = [coordinate.coordinate_key for coordinate in ordered]
    if len(coordinate_keys) != len(set(coordinate_keys)):
        raise ValueError("dynamic query manifest contains a coordinate collision")
    rows = tuple(
        {
            "query_id": f"{coordinate.query_id}__path_{extension_family}",
            "base_query_id": coordinate.query_id,
            "extension_family": extension_family,
            "coordinate_kind": coordinate.kind.value,
            "coordinate": coordinate.canonical_value,
            "query": coordinate.literal_query(extension_family),
            "coordinate_sha256": _hash(asdict(coordinate)),
        }
        for coordinate in ordered
        for extension_family in ("yml", "yaml")
    )
    ids = [row["query_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("dynamic query manifest contains a collision")
    if any(not _SAFE_ID.fullmatch(query_id) for query_id in ids):
        raise ValueError("dynamic query ID violates safe identifier contract")
    return rows


def dynamic_discovery_config(
    base: DiscoveryConfig, coordinates: Sequence[VerifiedCoordinate]
) -> DiscoveryConfig:
    manifest = dynamic_query_manifest(coordinates)
    queries = tuple(
        QueryDefinition(
            row["query_id"],
            "reverse_external_coordinate",
            row["query"],
            row["base_query_id"],
            row["extension_family"],
        )
        for row in manifest
    )
    if not queries:
        raise ValueError("a dynamic discovery iteration requires at least one query")
    return replace(
        base,
        queries=queries,
        query_by_id={query.query_id: query for query in queries},
    )


@dataclass(frozen=True)
class IterationIdentity:
    iteration: int
    preceding_manifest_sha256: str
    input_coordinates: tuple[VerifiedCoordinate, ...]
    dynamic_queries: tuple[dict[str, str], ...]
    verified_coordinate_ledger_sha256: str
    candidate_snapshot_sha256: str
    repository_snapshot_sha256: str
    config_sha256: str
    source_tree_sha256: str
    invocation_sha256: str

    @property
    def identity_sha256(self) -> str:
        return _hash(asdict(self))


def build_iteration_identity(
    *,
    iteration: int,
    preceding_manifest_sha256: str,
    input_coordinates: Sequence[VerifiedCoordinate],
    verified_coordinate_ledger_sha256: str,
    candidate_snapshot_sha256: str,
    repository_snapshot_sha256: str,
    config_sha256: str,
    source_tree_sha256: str,
    invocation_sha256: str,
) -> IterationIdentity:
    hashes = (
        preceding_manifest_sha256,
        verified_coordinate_ledger_sha256,
        candidate_snapshot_sha256,
        repository_snapshot_sha256,
        config_sha256,
        source_tree_sha256,
        invocation_sha256,
    )
    if iteration < 1 or any(not _SHA256.fullmatch(value) for value in hashes):
        raise ValueError("invalid composite iteration identity")
    inputs = tuple(sorted(input_coordinates))
    return IterationIdentity(
        iteration,
        preceding_manifest_sha256,
        inputs,
        dynamic_query_manifest(inputs),
        verified_coordinate_ledger_sha256,
        candidate_snapshot_sha256,
        repository_snapshot_sha256,
        config_sha256,
        source_tree_sha256,
        invocation_sha256,
    )


def _safe_reference(
    root: Path,
    reference: Mapping[str, Any],
    *,
    extra_keys: frozenset[str] = frozenset(),
) -> Path:
    if not isinstance(reference, dict):
        raise RuntimeError("COMPOSITE_REFERENCE_SCHEMA_INVALID")
    if set(reference) != {"path", "sha256", *extra_keys}:
        raise RuntimeError("COMPOSITE_REFERENCE_SCHEMA_INVALID")
    raw = reference.get("path")
    digest = reference.get("sha256")
    if not isinstance(raw, str) or not _SHA256.fullmatch(str(digest)):
        raise RuntimeError("COMPOSITE_REFERENCE_INVALID")
    relative = PurePosixPath(raw)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError("COMPOSITE_REFERENCE_INVALID")
    path = (root / Path(*relative.parts)).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise RuntimeError("COMPOSITE_REFERENCE_ESCAPE") from error
    if not path.is_file() or path.is_symlink() or _file_hash(path) != digest:
        raise RuntimeError("COMPOSITE_REFERENCE_HASH_MISMATCH")
    return path


def _load_exact_json(path: Path, expected_keys: frozenset[str], error: str) -> Mapping[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exception:
        raise RuntimeError(error) from exception
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise RuntimeError(error)
    return value


_INVOCATION_KEYS = frozenset(
    {
        "schema_version",
        "authority_mode",
        "code_commit",
        "source_manifest",
        "source_tree_sha256",
        "dependency_lock_path",
        "dependency_lock_sha256",
    }
)


def _git_blob(repository_root: Path, commit: str, relative: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(repository_root), "show", f"{commit}:{relative}"],
        check=False,
        capture_output=True,
    )
    if completed.returncode != 0:
        raise RuntimeError("INVOCATION_COMMIT_BLOB_UNAVAILABLE")
    return completed.stdout


def validate_invocation(
    path: Path,
    *,
    repository_root: Path,
) -> Mapping[str, Any]:
    """Revalidate every recorded scientific source and ``uv.lock`` at one commit."""
    row = _load_exact_json(path, _INVOCATION_KEYS, "INVOCATION_SCHEMA_INVALID")
    if row.get("schema_version") != 1 or row.get("authority_mode") != "git_checkout":
        raise RuntimeError("INVOCATION_AUTHORITY_UNSUPPORTED")
    commit = row.get("code_commit")
    if not isinstance(commit, str) or not _SHA1.fullmatch(commit):
        raise RuntimeError("INVOCATION_COMMIT_INVALID")
    try:
        resolved = _git_text(repository_root, "rev-parse", f"{commit}^{{commit}}")
    except ValueError as exception:
        raise RuntimeError("INVOCATION_COMMIT_UNAVAILABLE") from exception
    if resolved != commit:
        raise RuntimeError("INVOCATION_COMMIT_INVALID")
    source_manifest = row.get("source_manifest")
    if not isinstance(source_manifest, list) or not source_manifest:
        raise RuntimeError("INVOCATION_SOURCE_MANIFEST_INVALID")
    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in source_manifest:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
            raise RuntimeError("INVOCATION_SOURCE_MANIFEST_INVALID")
        relative = item.get("path")
        digest = item.get("sha256")
        if not isinstance(relative, str) or not _SHA256.fullmatch(str(digest)):
            raise RuntimeError("INVOCATION_SOURCE_MANIFEST_INVALID")
        pure = PurePosixPath(relative)
        if pure.is_absolute() or ".." in pure.parts or relative in seen:
            raise RuntimeError("INVOCATION_SOURCE_MANIFEST_INVALID")
        seen.add(relative)
        current = repository_root / Path(*pure.parts)
        if not current.is_file() or current.is_symlink():
            raise RuntimeError("INVOCATION_SOURCE_BLOB_UNAVAILABLE")
        committed = _git_blob(repository_root, commit, relative)
        if hashlib.sha256(committed).hexdigest() != digest or _file_hash(current) != digest:
            raise RuntimeError("INVOCATION_SOURCE_BLOB_MISMATCH")
        normalized.append({"path": relative, "sha256": str(digest)})
    if source_manifest != sorted(normalized, key=lambda item: item["path"]):
        raise RuntimeError("INVOCATION_SOURCE_MANIFEST_NOT_CANONICAL")
    if row.get("source_tree_sha256") != _hash(source_manifest):
        raise RuntimeError("INVOCATION_SOURCE_TREE_MISMATCH")
    lock_path = row.get("dependency_lock_path")
    lock_digest = row.get("dependency_lock_sha256")
    if lock_path != "uv.lock" or not _SHA256.fullmatch(str(lock_digest)):
        raise RuntimeError("INVOCATION_LOCK_INVALID")
    current_lock = repository_root / "uv.lock"
    committed_lock = _git_blob(repository_root, commit, "uv.lock")
    if (
        not current_lock.is_file()
        or _file_hash(current_lock) != lock_digest
        or hashlib.sha256(committed_lock).hexdigest() != lock_digest
    ):
        raise RuntimeError("INVOCATION_LOCK_MISMATCH")
    return row


@dataclass(frozen=True)
class ValidatedComposite:
    manifest_sha256: str
    coordinates: tuple[VerifiedCoordinate, ...]
    iteration_count: int
    dynamic_queries: tuple[QueryRetrieval, ...] = ()
    repositories: tuple[Mapping[str, Any], ...] = ()
    candidate_identity_ledger: Path | None = None
    ready_repositories: tuple[Mapping[str, str], ...] = ()
    dynamic_query_iterations: tuple[tuple[str, int], ...] = ()


def _coordinate_from_mapping(value: Mapping[str, Any]) -> VerifiedCoordinate:
    if set(value) != {
        "kind",
        "owner",
        "repository",
        "path",
        "github_node_id",
        "pinned_tip",
        "evidence_path",
        "evidence_blob_sha256",
        "invocation_chains",
        "config_sha256",
        "source_tree_sha256",
        "derivation_reason",
    }:
        raise ValueError("coordinate schema is invalid")
    return VerifiedCoordinate(
        kind=CoordinateKind(str(value["kind"])),
        owner=str(value["owner"]),
        repository=str(value["repository"]),
        path=str(value["path"]),
        github_node_id=str(value["github_node_id"]),
        pinned_tip=str(value["pinned_tip"]),
        evidence_path=str(value["evidence_path"]),
        evidence_blob_sha256=str(value["evidence_blob_sha256"]),
        invocation_chains=tuple(str(item) for item in value["invocation_chains"]),
        config_sha256=str(value["config_sha256"]),
        source_tree_sha256=str(value["source_tree_sha256"]),
        derivation_reason=str(value["derivation_reason"]),
    )


def iteration_manifest_payload(
    *,
    identity: IterationIdentity,
    output_coordinates: Sequence[VerifiedCoordinate],
    dynamic_run_manifest: Mapping[str, str],
    acquisition_manifest: Mapping[str, str],
    verification_ledger: Mapping[str, str],
    coordinate_ledger: Mapping[str, str],
    candidate_snapshot: Mapping[str, str],
    repository_snapshot: Mapping[str, str],
    invocation: Mapping[str, str],
    unresolved: Sequence[str] = (),
    fixed_point: bool,
) -> dict[str, Any]:
    """Build an exact immutable child record after all referenced work completes."""
    unresolved_rows = sorted(set(unresolved))
    status = "ITERATION_COMPLETE" if not unresolved_rows else "ITERATION_INCOMPLETE"
    return {
        "schema_version": 1,
        "status": status,
        "iteration": identity.iteration,
        "identity_sha256": identity.identity_sha256,
        "preceding_manifest_sha256": identity.preceding_manifest_sha256,
        "input_coordinates": [asdict(row) for row in identity.input_coordinates],
        "dynamic_query_manifest": list(identity.dynamic_queries),
        "verified_coordinate_ledger_sha256": identity.verified_coordinate_ledger_sha256,
        "candidate_snapshot_sha256": identity.candidate_snapshot_sha256,
        "repository_snapshot_sha256": identity.repository_snapshot_sha256,
        "config_sha256": identity.config_sha256,
        "source_tree_sha256": identity.source_tree_sha256,
        "invocation_sha256": identity.invocation_sha256,
        "dynamic_run_manifest": dict(dynamic_run_manifest),
        "acquisition_manifest": dict(acquisition_manifest),
        "verification_ledger": dict(verification_ledger),
        "coordinate_ledger": dict(coordinate_ledger),
        "candidate_snapshot": dict(candidate_snapshot),
        "repository_snapshot": dict(repository_snapshot),
        "invocation": dict(invocation),
        "output_coordinates": [asdict(row) for row in sorted(output_coordinates)],
        "unresolved": unresolved_rows,
        "fixed_point": fixed_point,
    }


def coordinate_ledger_payload(
    coordinates: Sequence[VerifiedCoordinate],
    unresolved: Sequence[str],
    *,
    config_sha256: str,
    source_tree_sha256: str,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "coordinates": [asdict(item) for item in sorted(coordinates)],
        "unresolved": sorted(set(unresolved)),
        "config_sha256": config_sha256,
        "source_tree_sha256": source_tree_sha256,
    }


def candidate_snapshot_payload(
    queries: Sequence[QueryRetrieval], run_manifest_sha256: str
) -> dict[str, Any]:
    by_node: dict[str, str] = {}
    for query in queries:
        for membership in query.memberships:
            if not membership.repository_full_name:
                raise RuntimeError("CANDIDATE_SNAPSHOT_REPOSITORY_NAME_MISSING")
            previous = by_node.get(membership.repository_node_id)
            if previous is not None and previous != membership.repository_full_name:
                raise RuntimeError("CANDIDATE_SNAPSHOT_REPOSITORY_IDENTITY_CONTRADICTION")
            by_node[membership.repository_node_id] = membership.repository_full_name
    repositories = sorted(by_node.items())
    return {
        "schema_version": 1,
        "run_manifest_sha256": run_manifest_sha256,
        "repositories": [
            {"github_node_id": node_id, "requested_repository": name}
            for node_id, name in repositories
        ],
    }


def repository_snapshot_payload(repositories: Sequence[PinnedRepository]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "repositories": [
            {
                "canonical_repository": row.canonical_repository,
                "github_node_id": row.github_node_id,
                "pinned_tip": row.pinned_tip,
                "snapshot_sha256": row.snapshot_sha256,
            }
            for row in sorted(
                repositories,
                key=lambda item: (item.github_node_id, item.canonical_repository),
            )
        ],
    }


def _parse_ready_source_snapshot(path: Path) -> tuple[Mapping[str, str], ...]:
    """Parse the authenticated ready-source repository identity/pin boundary."""
    if path.suffix.lower() == ".parquet":
        table = pq.read_table(path)
        required = {
            "state",
            "github_node_id",
            "requested_identity",
            "canonical_repository",
            "pinned_default_tip_sha",
        }
        if not required.issubset(table.column_names):
            raise RuntimeError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        raw_rows = [row for row in table.to_pylist() if row.get("state") == "ELIGIBLE"]
    else:
        row = _load_exact_json(
            path,
            frozenset({"schema_version", "repositories"}),
            "READY_SOURCE_SNAPSHOT_SCHEMA_INVALID",
        )
        if row.get("schema_version") != 1 or not isinstance(row.get("repositories"), list):
            raise RuntimeError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        raw_rows = list(row["repositories"])
    normalized: list[Mapping[str, str]] = []
    seen: set[str] = set()
    for item in raw_rows:
        if not isinstance(item, dict):
            raise RuntimeError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        node = item.get("github_node_id")
        requested = item.get("requested_identity", item.get("requested_repository"))
        canonical = item.get("canonical_repository")
        tip = item.get("pinned_default_tip_sha", item.get("pinned_tip"))
        if (
            not isinstance(node, str)
            or not node
            or not isinstance(requested, str)
            or not isinstance(canonical, str)
            or not isinstance(tip, str)
            or not _SHA1.fullmatch(tip)
            or node in seen
        ):
            raise RuntimeError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID")
        try:
            normalized_requested = normalize_github_repository(requested)
            normalized_canonical = normalize_github_repository(canonical)
        except ValueError as exception:
            raise RuntimeError("READY_SOURCE_SNAPSHOT_SCHEMA_INVALID") from exception
        seen.add(node)
        normalized.append(
            {
                "github_node_id": node,
                "requested_identity": requested,
                "normalized_requested_identity": normalized_requested,
                "canonical_repository": normalized_canonical,
                "pinned_tip": tip.lower(),
            }
        )
    return tuple(sorted(normalized, key=lambda item: item["github_node_id"]))


def _reconcile_initial_repository_universe(
    *,
    initial_repositories: Sequence[Mapping[str, Any]],
    ready_repositories: Sequence[Mapping[str, str]],
    static_queries: Sequence[QueryRetrieval],
) -> None:
    initial_by_node = {str(item["github_node_id"]): item for item in initial_repositories}
    if len(initial_by_node) != len(initial_repositories):
        raise RuntimeError("INITIAL_REPOSITORY_SNAPSHOT_NOT_CANONICAL")
    ready_by_node = {str(item["github_node_id"]): item for item in ready_repositories}
    static_requested: dict[str, set[str]] = {}
    for query in static_queries:
        for membership in query.memberships:
            if membership.channel == "reverse_external_coordinate":
                raise RuntimeError("STATIC_QUERY_STAGE_CONTRADICTION")
            if not isinstance(membership.repository_full_name, str):
                raise RuntimeError("STATIC_REPOSITORY_IDENTITY_BINDING_MISMATCH")
            static_requested.setdefault(membership.repository_node_id, set()).add(
                normalize_github_repository(membership.repository_full_name)
            )
    required_nodes = set(ready_by_node) | set(static_requested)
    if set(initial_by_node) != required_nodes:
        raise RuntimeError("INITIAL_REPOSITORY_UNIVERSE_MISMATCH")
    for node, initial in initial_by_node.items():
        canonical = normalize_github_repository(str(initial["canonical_repository"]))
        tip = str(initial["pinned_tip"]).lower()
        ready = ready_by_node.get(node)
        if ready is not None and (
            ready["canonical_repository"] != canonical or ready["pinned_tip"] != tip
        ):
            raise RuntimeError("READY_SOURCE_REPOSITORY_BINDING_MISMATCH")
        if node in static_requested and ready is None and canonical not in static_requested[node]:
            raise RuntimeError("STATIC_REPOSITORY_IDENTITY_BINDING_MISMATCH")


def caller_verification_payload(result: CallerVerificationResult) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "verified": [asdict(item) for item in result.verified],
        "unresolved": list(result.unresolved),
    }


def acquisition_manifest_payload(
    repositories: Sequence[PinnedRepository],
    *,
    candidate_snapshot_sha256: str,
    repository_snapshot_sha256: str,
    acquisition_provenance: Mapping[str, str],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "state": "COMPLETE",
        "candidate_snapshot_sha256": candidate_snapshot_sha256,
        "repository_snapshot_sha256": repository_snapshot_sha256,
        "acquired_repository_node_ids": sorted(row.github_node_id for row in repositories),
        "acquisition_provenance": dict(acquisition_provenance),
    }


@dataclass(frozen=True)
class DynamicRunEvidence:
    cache_root: Path
    run_id: str
    run_manifest: Path


@dataclass(frozen=True)
class CallerAcquisitionBatch:
    repositories: tuple[PinnedRepository, ...]
    evidence_manifest: Path


DynamicSearchRunner = Callable[[DiscoveryConfig, str, Path], DynamicRunEvidence]
CallerAcquirer = Callable[
    [tuple[tuple[str, str], ...], int, Path],
    CallerAcquisitionBatch,
]


@dataclass(frozen=True)
class AuthenticatedRefResolution:
    canonical_repository: str
    github_node_id: str
    requested_ref: str
    resolved_sha: str
    response_record_id: str
    response_body_sha256: str
    repository: PinnedRepository
    evidence_manifest: Path
    requested_repository: str | None = None

    def __post_init__(self) -> None:
        if (
            normalize_github_repository(self.canonical_repository)
            != self.repository.canonical_repository.lower()
            or normalize_github_repository(
                self.requested_repository or self.canonical_repository
            )
            != (self.requested_repository or self.canonical_repository).lower()
            or self.github_node_id != self.repository.github_node_id
            or not self.requested_ref
            or "${{" in self.requested_ref
            or not _SHA1.fullmatch(self.resolved_sha)
            or self.resolved_sha != self.repository.pinned_tip
            or not _SHA256.fullmatch(self.response_record_id)
            or not _SHA256.fullmatch(self.response_body_sha256)
            or not self.evidence_manifest.is_file()
        ):
            raise ValueError("authenticated ref resolution evidence is invalid")


ExternalRefResolver = Callable[[str, str], AuthenticatedRefResolution | None]
ExternalRefResolverFactory = Callable[
    [
        Path,
        Callable[[], tuple[PinnedRepository, ...]],
        Callable[[PinnedRepository], None],
    ],
    ExternalRefResolver,
]


def pinned_external_loader(
    repositories: Sequence[PinnedRepository],
    *,
    ref_resolver: ExternalRefResolver | None = None,
    resolution_sink: list[AuthenticatedRefResolution] | None = None,
) -> Callable[[str, str, str], ExternalWorkflowSource | None]:
    """Resolve a SHA directly or a literal ref through authenticated API evidence."""
    by_name_and_tip = {
        (item.canonical_repository.lower(), item.pinned_tip): item for item in repositories
    }

    def load(repository: str, artifact_path: str, revision: str) -> ExternalWorkflowSource | None:
        try:
            canonical = normalize_github_repository(repository)
        except ValueError:
            return None
        if not revision or "${{" in revision:
            return None
        source = by_name_and_tip.get((canonical, revision.lower()))
        if source is None:
            if ref_resolver is None:
                return None
            resolution = ref_resolver(canonical, revision)
            if (
                resolution is None
                or normalize_github_repository(
                    resolution.requested_repository or resolution.canonical_repository
                )
                != canonical
                or resolution.requested_ref != revision
            ):
                return None
            source = resolution.repository
            if resolution_sink is not None and resolution not in resolution_sink:
                resolution_sink.append(resolution)
        return ExternalWorkflowSource(source.checkout, artifact_path, source.pinned_tip)

    return load


def github_external_ref_resolver_factory(
    *,
    token: str,
    repository_root: Path,
    methodology_path: Path,
    git_cache_root: Path,
    api_version: str = "2026-03-10",
    transport: httpx.BaseTransport | None = None,
) -> ExternalRefResolverFactory:
    """Build the live adapter for literal GitHub branch/tag refs.

    Both namespaces are queried to make an unqualified literal deterministic.
    Annotated tags are peeled through authenticated ``git/tags`` responses until
    a commit is reached; ambiguity, cycles, missing objects, or non-commit
    terminals abstain.  The resolved commit is then independently acquired and
    verified by the frozen local-Git adapter.
    """
    if not token:
        raise ValueError("GitHub token must not be empty")

    def factory(
        evidence_root: Path,
        repositories: Callable[[], tuple[PinnedRepository, ...]],
        register: Callable[[PinnedRepository], None],
    ) -> ExternalRefResolver:
        from sbomtrail.revision.github_discovery import ImmutableResponseCache
        from sbomtrail.revision.repository_acquisition import (
            PRIVATE_RESEARCH_WORKSPACE_ROLE,
            AcquisitionState,
            RepositoryAcquisitionRequest,
            acquire_repository,
            capture_code_provenance,
            load_local_git_contract,
        )

        evidence_root.mkdir(parents=True, exist_ok=True)
        response_cache = ImmutableResponseCache(evidence_root / "github-responses")
        contract = load_local_git_contract(methodology_path)
        code_provenance = capture_code_provenance(
            repository_root,
            DISCOVERY_SOURCE_PATHS,
            executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
        )
        memo: dict[tuple[str, str], AuthenticatedRefResolution | None] = {}

        def request(path: str) -> tuple[int, Mapping[str, Any] | None, dict[str, str]]:
            started = datetime.now(tz=UTC)
            with httpx.Client(
                base_url="https://api.github.com",
                transport=transport,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "X-GitHub-Api-Version": api_version,
                    "User-Agent": "sbomtrail-revision-ref-resolution",
                },
                timeout=30.0,
            ) as client:
                response = client.get(path)
            completed = datetime.now(tz=UTC)
            record_id, body_sha256 = response_cache.store(
                method="GET",
                url=str(response.request.url.copy_with(query=None)),
                request_parameters={},
                api_version=api_version,
                started_at=started,
                completed_at=completed,
                response=response,
            )
            try:
                payload = response.json()
            except ValueError:
                payload = None
            return (
                response.status_code,
                payload if isinstance(payload, dict) else None,
                {"record_id": record_id, "body_sha256": body_sha256, "path": path},
            )

        def object_from_ref(
            canonical: str, namespace: str, requested_ref: str
        ) -> tuple[str, str, list[dict[str, str]]] | None:
            owner, name = canonical.split("/", 1)
            encoded = quote(requested_ref, safe="/")
            status, payload, receipt = request(
                f"/repos/{owner}/{name}/git/ref/{namespace}/{encoded}"
            )
            receipts = [receipt]
            if status == 404:
                return None
            if status != 200 or payload is None:
                raise RuntimeError("GITHUB_REF_RESOLUTION_INCOMPLETE")
            obj = payload.get("object")
            if not isinstance(obj, dict):
                raise RuntimeError("GITHUB_REF_RESPONSE_INVALID")
            object_type = obj.get("type")
            sha = str(obj.get("sha", "")).lower()
            if object_type not in {"commit", "tag"} or not _SHA1.fullmatch(sha):
                raise RuntimeError("GITHUB_REF_RESPONSE_INVALID")
            visited: set[str] = set()
            while object_type == "tag":
                if sha in visited:
                    raise RuntimeError("GITHUB_ANNOTATED_TAG_CYCLE")
                visited.add(sha)
                status, tag_payload, receipt = request(
                    f"/repos/{owner}/{name}/git/tags/{sha}"
                )
                receipts.append(receipt)
                if status != 200 or tag_payload is None:
                    raise RuntimeError("GITHUB_ANNOTATED_TAG_INCOMPLETE")
                tag_object = tag_payload.get("object")
                if not isinstance(tag_object, dict):
                    raise RuntimeError("GITHUB_ANNOTATED_TAG_INVALID")
                object_type = tag_object.get("type")
                sha = str(tag_object.get("sha", "")).lower()
                if object_type not in {"commit", "tag"} or not _SHA1.fullmatch(sha):
                    raise RuntimeError("GITHUB_ANNOTATED_TAG_INVALID")
            return sha, namespace, receipts

        def resolve(canonical_raw: str, requested_ref: str) -> AuthenticatedRefResolution | None:
            requested_repository = normalize_github_repository(canonical_raw)
            key = (requested_repository, requested_ref)
            if key in memo:
                return memo[key]
            if not requested_ref or "${{" in requested_ref:
                memo[key] = None
                return None
            base_by_name = {
                item.canonical_repository.lower(): item for item in repositories()
            }
            base = base_by_name.get(requested_repository)
            canonical = requested_repository
            canonicalization_receipts: list[dict[str, str]] = []
            if base is None:
                owner, name = requested_repository.split("/", 1)
                status, repository_payload, receipt = request(f"/repos/{owner}/{name}")
                if status == 404:
                    memo[key] = None
                    return None
                if status != 200 or repository_payload is None:
                    raise RuntimeError("GITHUB_REPOSITORY_CANONICALIZATION_INCOMPLETE")
                try:
                    canonical = normalize_github_repository(
                        str(repository_payload["full_name"])
                    )
                except (KeyError, TypeError, ValueError) as exception:
                    raise RuntimeError(
                        "GITHUB_REPOSITORY_CANONICALIZATION_INVALID"
                    ) from exception
                node_id = repository_payload.get("node_id")
                if not isinstance(node_id, str) or not node_id:
                    raise RuntimeError("GITHUB_REPOSITORY_CANONICALIZATION_INVALID")
                base_node_id = node_id
                canonicalization_receipts.append(receipt)
            else:
                base_node_id = base.github_node_id
            if _SHA1.fullmatch(requested_ref):
                resolved_sha = requested_ref.lower()
                namespace = "exact_sha"
                receipts: list[dict[str, str]] = canonicalization_receipts
            else:
                branch = object_from_ref(canonical, "heads", requested_ref)
                tag = object_from_ref(canonical, "tags", requested_ref)
                if (branch is None) == (tag is None):
                    memo[key] = None
                    return None
                resolved_sha, namespace, ref_receipts = branch or tag  # type: ignore[misc]
                receipts = [*canonicalization_receipts, *ref_receipts]
            source_payload = {
                "requested_repository": requested_repository,
                "canonical_repository": canonical,
                "github_node_id": base_node_id,
                "requested_ref": requested_ref,
                "namespace": namespace,
                "resolved_sha": resolved_sha,
                "response_receipts": receipts,
            }
            source_sha256 = _hash(source_payload)
            request_row = RepositoryAcquisitionRequest(
                github_node_id=base_node_id,
                canonical_repository=canonical,
                default_branch=requested_ref,
                pinned_default_tip_sha=resolved_sha,
                remote_url=f"https://github.com/{canonical}.git",
            )
            acquisition_run_id = f"external-ref-{source_sha256}"
            acquired = acquire_repository(
                request_row,
                cache_root=git_cache_root,
                run_id=acquisition_run_id,
                contract=contract,
                source_snapshot_sha256=source_sha256,
                code_provenance=code_provenance,
                token=None,
            )
            if (
                acquired.state is not AcquisitionState.COMPLETE
                or acquired.resolved_tip != resolved_sha
            ):
                raise RuntimeError("GITHUB_REF_GIT_ACQUISITION_INCOMPLETE")
            checkout = git_cache_root / "worktrees" / f"{acquired.cache_key}-{resolved_sha}"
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
                        resolved_sha,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if completed.returncode != 0:
                    raise RuntimeError("GITHUB_REF_CHECKOUT_INCOMPLETE")
            repository = PinnedRepository(
                canonical,
                base_node_id,
                resolved_sha,
                checkout,
                git_snapshot_sha256(checkout, resolved_sha),
            )
            register(repository)
            acquisition_copy = _copy_evidence(
                acquired.manifest_path,
                evidence_root / "git-manifests" / acquired.manifest_path.name,
            )
            aggregate_record = _hash(receipts)
            aggregate_body = _hash([item["body_sha256"] for item in receipts])
            evidence = _write_json(
                evidence_root / "records" / f"{source_sha256}.json",
                {
                    "schema_version": 1,
                    **source_payload,
                    "response_record_id": aggregate_record,
                    "response_body_sha256": aggregate_body,
                    "acquisition_manifest": _reference(evidence_root, acquisition_copy),
                    "snapshot_sha256": repository.snapshot_sha256,
                },
            )
            result = AuthenticatedRefResolution(
                canonical_repository=canonical,
                github_node_id=base_node_id,
                requested_ref=requested_ref,
                resolved_sha=resolved_sha,
                response_record_id=aggregate_record,
                response_body_sha256=aggregate_body,
                repository=repository,
                evidence_manifest=evidence,
                requested_repository=requested_repository,
            )
            memo[key] = result
            return result

        return resolve

    return factory


def run_github_dynamic_search(
    config: DiscoveryConfig,
    run_id: str,
    cache_root: Path,
    *,
    token: str,
    repository_root: Path,
) -> DynamicRunEvidence:
    """Production adapter for one authenticated schema-v4 dynamic query batch."""
    from sbomtrail.revision.github_discovery import (
        DiscoveryCheckpointStore,
        ExclusiveDiscoveryRunLock,
        GitHubCodeSearchClient,
        GitHubDiscoveryOrchestrator,
        ImmutableResponseCache,
        build_discovery_run_identity,
    )

    run_root = cache_root / "runs" / run_id
    with ExclusiveDiscoveryRunLock(cache_root):
        identity = build_discovery_run_identity(
            repository_root=repository_root,
            config=config,
            run_id=run_id,
        )
        store = DiscoveryCheckpointStore(run_root / "checkpoints", config.sha256, identity)
        if not store.finalized:
            store.recover_interrupted()
            commit = _git_text(repository_root, "rev-parse", "HEAD")
            store.record_invocation(
                code_commit=commit,
                dependency_lock_sha256=_file_hash(repository_root / "uv.lock"),
                api_version=config.github_api_version,
                repository_root=repository_root,
            )
        with GitHubCodeSearchClient(
            token=token,
            api_version=config.github_api_version,
            cache=ImmutableResponseCache(run_root),
            retry_schedule_seconds=config.retry_schedule_seconds,
        ) as client:
            result = GitHubDiscoveryOrchestrator(config, client, store).run()
    if not result.complete:
        raise RuntimeError("DISCOVERY_INCOMPLETE:DYNAMIC_SEARCH")
    manifest = run_root / "run_manifest.json"
    if not manifest.is_file():
        raise RuntimeError("DYNAMIC_RUN_MANIFEST_MISSING")
    return DynamicRunEvidence(cache_root, run_id, manifest)


def acquire_github_callers(
    candidates: tuple[tuple[str, str], ...],
    iteration: int,
    work_root: Path,
    *,
    token: str,
    repository_root: Path,
    methodology_path: Path,
    git_cache_root: Path,
) -> CallerAcquisitionBatch:
    """Canonicalize, pin, acquire, and check out every recalled caller."""
    from sbomtrail.revision.github_discovery import ImmutableResponseCache
    from sbomtrail.revision.repository_acquisition import (
        PRIVATE_RESEARCH_WORKSPACE_ROLE,
        AcquisitionState,
        acquire_repository,
        capture_code_provenance,
        load_local_git_contract,
        request_from_snapshot,
    )
    from sbomtrail.revision.repository_retrieval import (
        GitHubRepositorySnapshotClient,
        RepositorySnapshotCheckpointStore,
        retrieve_repository_snapshots,
    )

    work_root.mkdir(parents=True, exist_ok=True)
    methodology_sha256 = _file_hash(methodology_path)
    checkpoints = RepositorySnapshotCheckpointStore(
        work_root / "repository-checkpoints", methodology_sha256
    )
    requested_names = tuple(sorted({name for _, name in candidates}))
    with GitHubRepositorySnapshotClient(
        token=token,
        api_version="2026-03-10",
        cache=ImmutableResponseCache(work_root / "github-responses"),
    ) as client:
        snapshots = retrieve_repository_snapshots(requested_names, client, checkpoints)
    expected_nodes_by_requested = {name.lower(): node for node, name in candidates}
    requests = []
    for snapshot in snapshots:
        expected_node = expected_nodes_by_requested.get(snapshot.normalized_requested_identity)
        if (
            snapshot.state != "ELIGIBLE"
            or snapshot.github_node_id != expected_node
            or snapshot.canonical_repository is None
            or snapshot.default_branch is None
            or snapshot.pinned_default_tip_sha is None
        ):
            raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_CANONICALIZATION")
        requests.append(request_from_snapshot(asdict(snapshot)))
    if len(requests) != len({node for node, _ in candidates}):
        raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_CANONICALIZATION")
    contract = load_local_git_contract(methodology_path)
    provenance = capture_code_provenance(
        repository_root,
        DISCOVERY_SOURCE_PATHS,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
    )
    source_snapshot_sha256 = _hash(
        [{"github_node_id": node, "requested_repository": name} for node, name in candidates]
    )
    acquisition_run_id = f"reverse-callers-{iteration:04d}-{source_snapshot_sha256}"
    rows: list[PinnedRepository] = []
    acquisition_records: list[dict[str, Any]] = []
    for request in sorted(
        requests, key=lambda item: (item.github_node_id, item.pinned_default_tip_sha)
    ):
        result = acquire_repository(
            request,
            cache_root=git_cache_root,
            run_id=acquisition_run_id,
            contract=contract,
            source_snapshot_sha256=source_snapshot_sha256,
            code_provenance=provenance,
            token=None,
        )
        if (
            result.state is not AcquisitionState.COMPLETE
            or result.resolved_tip != request.pinned_default_tip_sha
        ):
            raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_GIT_ACQUISITION")
        checkout = (
            git_cache_root / "worktrees" / f"{result.cache_key}-{request.pinned_default_tip_sha}"
        )
        if not checkout.exists():
            checkout.parent.mkdir(parents=True, exist_ok=True)
            completed = subprocess.run(
                [
                    "git",
                    "--git-dir",
                    str(result.repository_path),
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
                raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_CHECKOUT")
        snapshot_sha256 = git_snapshot_sha256(checkout, request.pinned_default_tip_sha)
        rows.append(
            PinnedRepository(
                request.canonical_repository,
                request.github_node_id,
                request.pinned_default_tip_sha,
                checkout,
                snapshot_sha256,
            )
        )
        copied_manifest = work_root / "git-manifests" / result.manifest_path.name
        _copy_evidence(result.manifest_path, copied_manifest)
        acquisition_records.append(
            {
                "canonical_repository": request.canonical_repository,
                "github_node_id": request.github_node_id,
                "pinned_tip": request.pinned_default_tip_sha,
                "snapshot_sha256": snapshot_sha256,
                "acquisition_manifest": _reference(work_root, copied_manifest),
            }
        )
    repositories = tuple(sorted(rows))
    inventory = _tree_inventory(work_root, require_nonempty=False)
    evidence_path = _write_json(
        work_root / "acquisition_provenance.json",
        {
            "schema_version": 1,
            "state": "COMPLETE",
            "run_id": acquisition_run_id,
            "source_snapshot_sha256": source_snapshot_sha256,
            "methodology_sha256": methodology_sha256,
            "code_provenance": provenance.payload(),
            "candidate_repositories": [
                {"github_node_id": node, "requested_repository": name}
                for node, name in candidates
            ],
            "repository_records": sorted(
                acquisition_records,
                key=lambda item: (item["github_node_id"], item["canonical_repository"]),
            ),
            "evidence_inventory": inventory,
            "evidence_inventory_sha256": _hash(inventory),
        },
    )
    return CallerAcquisitionBatch(repositories, evidence_path)


def _write_json(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise RuntimeError(f"immutable evidence already exists: {path}")
    path.write_bytes(_canonical(value))
    return path


def _copy_evidence(source: Path, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise RuntimeError(f"immutable evidence already exists: {destination}")
    destination.write_bytes(source.read_bytes())
    return destination


def _tree_inventory(root: Path, *, require_nonempty: bool = True) -> list[dict[str, str]]:
    if not root.is_dir() or root.is_symlink():
        raise RuntimeError("evidence tree root is unavailable")
    rows: list[dict[str, str]] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise RuntimeError("evidence tree contains a symlink")
        if path.is_dir():
            continue
        if not path.is_file():
            raise RuntimeError("evidence tree contains a non-regular file")
        rows.append(
            {
                "path": path.relative_to(root).as_posix(),
                "sha256": _file_hash(path),
            }
        )
    if require_nonempty and not rows:
        raise RuntimeError("evidence tree is empty")
    return rows


def _copy_evidence_tree(source: Path, destination: Path) -> list[dict[str, str]]:
    inventory = _tree_inventory(source)
    for row in inventory:
        _copy_evidence(source / row["path"], destination / row["path"])
    if _tree_inventory(destination) != inventory:
        raise RuntimeError("copied evidence tree inventory mismatch")
    return inventory


def _reference(root: Path, path: Path, **extra: str) -> dict[str, str]:
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    try:
        relative = resolved_path.relative_to(resolved_root).as_posix()
    except ValueError as exception:
        raise RuntimeError("executor evidence escaped package root") from exception
    return {"path": relative, "sha256": _file_hash(resolved_path), **extra}


def execute_reverse_fixed_point(
    *,
    destination: Path,
    static_run_manifest: Path,
    ready_source_snapshot: Path,
    initial_repositories: Sequence[PinnedRepository],
    required_initial_node_ids: Sequence[str],
    base_config: DiscoveryConfig,
    registry_path: Path,
    methodology_path: Path,
    invocation_path: Path,
    repository_root: Path,
    dynamic_runner: DynamicSearchRunner,
    caller_acquirer: CallerAcquirer,
    external_ref_resolver_factory: ExternalRefResolverFactory | None = None,
) -> Path:
    """Execute alternating reverse search/acquisition/verification to exact equality.

    The two effectful boundaries are explicit callbacks so the same orchestration
    runs against production GitHub/Git adapters and deterministic offline fakes.
    This function itself performs no network access and refuses to publish an
    incomplete iteration.
    """
    if destination.exists():
        raise RuntimeError(f"output destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
    published = False
    try:
        try:
            static_payload = json.loads(static_run_manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exception:
            raise RuntimeError("STATIC_RUN_MANIFEST_INVALID") from exception
        static_run_id = static_payload.get("run_id") if isinstance(static_payload, dict) else None
        if not isinstance(static_run_id, str) or not _SAFE_ID.fullmatch(static_run_id):
            raise RuntimeError("STATIC_RUN_MANIFEST_INVALID")
        static_source_root = static_run_manifest.parent
        static_cache_root = static_source_root.parent.parent
        from sbomtrail.revision.discovery_run_diagnostics import validate_discovery_run

        validated_static = validate_discovery_run(
            config=base_config,
            cache_root=static_cache_root,
            run_id=static_run_id,
        )
        if (
            validated_static.run_manifest_sha256 != _file_hash(static_run_manifest)
            or validated_static.identity.config_sha256 != base_config.sha256
        ):
            raise RuntimeError("STATIC_RUN_REPLAY_MISMATCH")
        candidate_queries: list[QueryRetrieval] = list(validated_static.queries)
        static_destination_root = staging / "static-cache/runs" / static_run_id
        static_inventory = _copy_evidence_tree(static_source_root, static_destination_root)
        static_inventory_path = _write_json(
            staging / "static-cache/inventory.json",
            {
                "schema_version": 1,
                "run_id": static_run_id,
                "files": static_inventory,
                "inventory_sha256": _hash(static_inventory),
            },
        )
        static_copy = static_destination_root / "run_manifest.json"
        ready_suffix = ready_source_snapshot.suffix or ".bin"
        ready_copy = _copy_evidence(
            ready_source_snapshot, staging / f"ready/snapshot{ready_suffix}"
        )
        ready_repositories = _parse_ready_source_snapshot(ready_copy)
        invocation_copy = _copy_evidence(invocation_path, staging / "provenance/invocation.json")
        invocation = validate_invocation(invocation_copy, repository_root=repository_root.resolve())
        source_tree_sha256 = str(invocation["source_tree_sha256"])
        config_sha256 = base_config.sha256
        all_repositories: dict[tuple[str, str], PinnedRepository] = {
            (item.github_node_id, item.pinned_tip): item for item in initial_repositories
        }
        ref_resolutions: list[AuthenticatedRefResolution] = []

        def register_ref_repository(repository: PinnedRepository) -> None:
            key = (repository.github_node_id, repository.pinned_tip)
            prior = all_repositories.get(key)
            if prior is not None and prior != repository:
                raise RuntimeError("REF_RESOLUTION_REPOSITORY_CONTRADICTION")
            all_repositories[key] = repository

        external_ref_resolver = (
            external_ref_resolver_factory(
                staging / "ref-resolutions",
                lambda: tuple(sorted(all_repositories.values())),
                register_ref_repository,
            )
            if external_ref_resolver_factory is not None
            else None
        )
        initial_nodes = {item.github_node_id for item in initial_repositories}
        if initial_nodes != set(required_initial_node_ids) or len(initial_nodes) != len(
            initial_repositories
        ):
            raise RuntimeError("DISCOVERY_INCOMPLETE:INITIAL_REPOSITORY_UNIVERSE")
        initial_repository_path = _write_json(
            staging / "seed/repository_snapshot.json",
            repository_snapshot_payload(initial_repositories),
        )
        initial_repository_rows = repository_snapshot_payload(initial_repositories)[
            "repositories"
        ]
        _reconcile_initial_repository_universe(
            initial_repositories=initial_repository_rows,
            ready_repositories=ready_repositories,
            static_queries=validated_static.queries,
        )

        def resolver() -> StaticWorkflowResolver:
            return StaticWorkflowResolver(
                registry_path=registry_path,
                methodology_path=methodology_path,
                external_loader=pinned_external_loader(
                    tuple(all_repositories.values()),
                    ref_resolver=external_ref_resolver,
                    resolution_sink=ref_resolutions,
                ),
            )

        seed_derivation = derive_verified_coordinates(
            tuple(all_repositories.values()),
            resolver=resolver(),
            config_sha256=config_sha256,
            source_tree_sha256=source_tree_sha256,
        )
        if not seed_derivation.complete:
            raise RuntimeError("DISCOVERY_INCOMPLETE:SEED_COORDINATE_DERIVATION")
        seed_path = _write_json(
            staging / "seed/coordinate_ledger.json",
            coordinate_ledger_payload(
                seed_derivation.coordinates,
                seed_derivation.unresolved,
                config_sha256=config_sha256,
                source_tree_sha256=source_tree_sha256,
            ),
        )
        known = {item.coordinate_key: item for item in seed_derivation.coordinates}
        queried: set[tuple[str, str]] = set()
        pending = tuple(sorted(seed_derivation.coordinates))
        preceding_sha256 = _file_hash(seed_path)
        iteration_references: list[dict[str, str]] = []
        dynamic_query_iterations: dict[str, int] = {}
        iteration = 0
        while pending:
            iteration += 1
            iteration_root = staging / f"iterations/{iteration:04d}"
            dynamic_cache = staging / f"dynamic-cache/{iteration:04d}"
            dynamic_config = dynamic_discovery_config(base_config, pending)
            run_identity = _hash(
                {
                    "preceding_manifest_sha256": preceding_sha256,
                    "iteration": iteration,
                    "dynamic_query_manifest": dynamic_query_manifest(pending),
                }
            )
            run_id = f"reverse-{iteration:04d}-{run_identity}"
            run_evidence = dynamic_runner(dynamic_config, run_id, dynamic_cache)
            if (
                run_evidence.run_id != run_id
                or run_evidence.cache_root.resolve() != dynamic_cache.resolve()
            ):
                raise RuntimeError("DYNAMIC_RUN_CALLBACK_BINDING_MISMATCH")
            from sbomtrail.revision.discovery_run_diagnostics import validate_discovery_run

            validated_dynamic = validate_discovery_run(
                config=dynamic_config,
                cache_root=dynamic_cache,
                run_id=run_id,
            )
            if (
                validated_dynamic.identity.config_sha256 != config_sha256
                or validated_dynamic.identity.source_tree_sha256 != source_tree_sha256
            ):
                raise RuntimeError("DYNAMIC_RUN_TOP_PROVENANCE_MISMATCH")
            candidate_queries.extend(validated_dynamic.queries)
            for query in validated_dynamic.queries:
                if query.query_id in dynamic_query_iterations:
                    raise RuntimeError("DYNAMIC_QUERY_EXECUTED_MORE_THAN_ONCE")
                dynamic_query_iterations[query.query_id] = iteration
            if (
                run_evidence.run_manifest.resolve()
                != (dynamic_cache / "runs" / run_id / "run_manifest.json").resolve()
                or _file_hash(run_evidence.run_manifest) != validated_dynamic.run_manifest_sha256
            ):
                raise RuntimeError("DYNAMIC_RUN_CALLBACK_REPLAY_MISMATCH")
            candidate_payload = candidate_snapshot_payload(
                validated_dynamic.queries, validated_dynamic.run_manifest_sha256
            )
            candidate_path = _write_json(
                iteration_root / "candidate_snapshot.json", candidate_payload
            )
            candidates = tuple(
                (str(item["github_node_id"]), str(item["requested_repository"]))
                for item in candidate_payload["repositories"]
            )
            acquisition_batch = caller_acquirer(
                candidates, iteration, iteration_root / "acquisition-work"
            )
            acquired = acquisition_batch.repositories
            if not acquisition_batch.evidence_manifest.is_file():
                raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_ACQUISITION_PROVENANCE")
            acquired_by_node = {item.github_node_id: item for item in acquired}
            if len(acquired_by_node) != len(acquired) or set(acquired_by_node) != {
                node for node, _ in candidates
            }:
                raise RuntimeError("DISCOVERY_INCOMPLETE:CALLER_ACQUISITION")
            all_repositories.update(
                {(item.github_node_id, item.pinned_tip): item for item in acquired}
            )
            repository_path = _write_json(
                iteration_root / "repository_snapshot.json",
                repository_snapshot_payload(acquired),
            )
            acquisition_path = _write_json(
                iteration_root / "acquisition_manifest.json",
                acquisition_manifest_payload(
                    acquired,
                    candidate_snapshot_sha256=_file_hash(candidate_path),
                    repository_snapshot_sha256=_file_hash(repository_path),
                    acquisition_provenance=_reference(
                        staging, acquisition_batch.evidence_manifest
                    ),
                ),
            )
            caller_result = verify_literal_reverse_callers(
                acquired,
                pending,
                resolver=resolver(),
            )
            if not caller_result.complete or {
                item.repository_node_id for item in caller_result.verified
            } != set(acquired_by_node):
                raise RuntimeError(
                    "DISCOVERY_INCOMPLETE:CALLER_VERIFICATION:" + "|".join(caller_result.unresolved)
                )
            verification_path = _write_json(
                iteration_root / "verification_ledger.json",
                caller_verification_payload(caller_result),
            )
            derivation = derive_verified_coordinates(
                acquired,
                resolver=resolver(),
                config_sha256=config_sha256,
                source_tree_sha256=source_tree_sha256,
            )
            if not derivation.complete:
                raise RuntimeError("DISCOVERY_INCOMPLETE:COORDINATE_DERIVATION")
            coordinate_path = _write_json(
                iteration_root / "coordinate_ledger.json",
                coordinate_ledger_payload(
                    derivation.coordinates,
                    derivation.unresolved,
                    config_sha256=config_sha256,
                    source_tree_sha256=source_tree_sha256,
                ),
            )
            new = tuple(item for item in derivation.coordinates if item.coordinate_key not in known)
            fixed_point = not new
            identity = build_iteration_identity(
                iteration=iteration,
                preceding_manifest_sha256=preceding_sha256,
                input_coordinates=pending,
                verified_coordinate_ledger_sha256=_file_hash(coordinate_path),
                candidate_snapshot_sha256=_file_hash(candidate_path),
                repository_snapshot_sha256=_file_hash(repository_path),
                config_sha256=config_sha256,
                source_tree_sha256=source_tree_sha256,
                invocation_sha256=_file_hash(invocation_copy),
            )
            dynamic_reference = _reference(
                staging,
                run_evidence.run_manifest,
                cache_root=dynamic_cache.relative_to(staging).as_posix(),
                run_id=run_id,
            )
            payload = iteration_manifest_payload(
                identity=identity,
                output_coordinates=derivation.coordinates,
                dynamic_run_manifest=dynamic_reference,
                acquisition_manifest=_reference(staging, acquisition_path),
                verification_ledger=_reference(staging, verification_path),
                coordinate_ledger=_reference(staging, coordinate_path),
                candidate_snapshot=_reference(staging, candidate_path),
                repository_snapshot=_reference(staging, repository_path),
                invocation=_reference(staging, invocation_copy),
                fixed_point=fixed_point,
            )
            iteration_path = _write_json(iteration_root / "iteration.json", payload)
            iteration_references.append(_reference(staging, iteration_path))
            queried.update(item.coordinate_key for item in pending)
            for item in derivation.coordinates:
                prior = known.get(item.coordinate_key)
                if prior is not None and prior != item:
                    raise RuntimeError("COORDINATE_EVIDENCE_CONTRADICTION")
                known[item.coordinate_key] = item
            preceding_sha256 = _file_hash(iteration_path)
            pending = tuple(sorted(item for item in new if item.coordinate_key not in queried))
            if fixed_point:
                break
        coordinates = tuple(sorted(known.values()))
        candidate_identity_path = staging / "outputs/candidate_identities.parquet"
        candidate_identity_path.parent.mkdir(parents=True, exist_ok=True)
        candidate_repositories = repository_snapshot_payload(
            tuple(all_repositories.values())
        )["repositories"]
        candidate_table = candidate_identity_table(
            queries=candidate_queries,
            repositories=candidate_repositories,
            ready_repositories=ready_repositories,
            dynamic_query_iterations=dynamic_query_iterations,
        )
        pq.write_table(
            candidate_table,
            candidate_identity_path,
            compression="zstd",
            write_statistics=True,
            version="2.6",
        )
        ref_resolution_path = _write_json(
            staging / "ref-resolutions/ledger.json",
            {
                "schema_version": 1,
                "resolutions": [
                    {
                        "requested_repository": (
                            item.requested_repository or item.canonical_repository
                        ),
                        "canonical_repository": item.canonical_repository,
                        "github_node_id": item.github_node_id,
                        "requested_ref": item.requested_ref,
                        "resolved_sha": item.resolved_sha,
                        "response_record_id": item.response_record_id,
                        "response_body_sha256": item.response_body_sha256,
                        "snapshot_sha256": item.repository.snapshot_sha256,
                        "evidence_manifest": _reference(staging, item.evidence_manifest),
                    }
                    for item in sorted(
                        ref_resolutions,
                        key=lambda row: (
                            row.canonical_repository,
                            row.requested_ref,
                            row.resolved_sha,
                        ),
                    )
                ],
            },
        )
        composite_path = _write_json(
            staging / "composite.json",
            {
                "schema_version": 1,
                "status": "DISCOVERY_FIXED_POINT",
                "static_run": {
                    **_reference(staging, static_copy),
                    "cache_root": "static-cache",
                    "run_id": static_run_id,
                    "inventory": _reference(staging, static_inventory_path),
                },
                "ready_source_snapshot": _reference(staging, ready_copy),
                "initial_repository_snapshot": _reference(staging, initial_repository_path),
                "ref_resolution_ledger": _reference(staging, ref_resolution_path),
                "seed_manifest": _reference(staging, seed_path),
                "iterations": iteration_references,
                "terminal_coordinate_sha256": _hash([asdict(item) for item in coordinates]),
                "outputs": {
                    "candidate_identities.parquet": _reference(
                        staging, candidate_identity_path
                    )
                },
                "source_manifest": invocation["source_manifest"],
                "source_tree_sha256": invocation["source_tree_sha256"],
                "invocation": _reference(staging, invocation_copy),
            },
        )
        validate_fixed_point_composite(
            composite_manifest=composite_path,
            evidence_root=staging,
            static_run_manifest_sha256=_file_hash(static_copy),
            base_config=base_config,
            repository_root=repository_root,
        )
        os.rename(staging, destination)
        published = True
        return destination / "composite.json"
    finally:
        if not published and staging.exists():
            for path in sorted(staging.rglob("*"), reverse=True):
                if path.is_file() or path.is_symlink():
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
            staging.rmdir()


def _parse_coordinate_ledger(
    path: Path,
) -> tuple[tuple[VerifiedCoordinate, ...], tuple[str, ...], str, str]:
    row = _load_exact_json(
        path,
        frozenset(
            {"schema_version", "coordinates", "unresolved", "config_sha256", "source_tree_sha256"}
        ),
        "COORDINATE_LEDGER_SCHEMA_INVALID",
    )
    if row.get("schema_version") != 1:
        raise RuntimeError("COORDINATE_LEDGER_SCHEMA_INVALID")
    coordinates_raw = row.get("coordinates")
    unresolved_raw = row.get("unresolved")
    if (
        not isinstance(coordinates_raw, list)
        or not isinstance(unresolved_raw, list)
        or not all(isinstance(item, str) and item for item in unresolved_raw)
    ):
        raise RuntimeError("COORDINATE_LEDGER_SCHEMA_INVALID")
    try:
        coordinates = tuple(_coordinate_from_mapping(item) for item in coordinates_raw)
    except (KeyError, TypeError, ValueError) as exception:
        raise RuntimeError("COORDINATE_LEDGER_SCHEMA_INVALID") from exception
    if coordinates != tuple(sorted(coordinates)) or len(
        {item.coordinate_key for item in coordinates}
    ) != len(coordinates):
        raise RuntimeError("COORDINATE_LEDGER_NOT_CANONICAL")
    unresolved = tuple(str(item) for item in unresolved_raw)
    if unresolved != tuple(sorted(set(unresolved))):
        raise RuntimeError("COORDINATE_LEDGER_NOT_CANONICAL")
    config = str(row.get("config_sha256"))
    source = str(row.get("source_tree_sha256"))
    if not _SHA256.fullmatch(config) or not _SHA256.fullmatch(source):
        raise RuntimeError("COORDINATE_LEDGER_PROVENANCE_INVALID")
    return coordinates, unresolved, config, source


def _parse_candidate_snapshot(
    path: Path, queries: Sequence[QueryRetrieval], run_manifest_sha256: str
) -> tuple[str, ...]:
    row = _load_exact_json(
        path,
        frozenset({"schema_version", "run_manifest_sha256", "repositories"}),
        "CANDIDATE_SNAPSHOT_SCHEMA_INVALID",
    )
    expected = candidate_snapshot_payload(queries, run_manifest_sha256)
    if row != expected:
        raise RuntimeError("CANDIDATE_SNAPSHOT_RECONCILIATION_FAILED")
    return tuple(item["github_node_id"] for item in expected["repositories"])


def _parse_repository_snapshot(path: Path) -> tuple[Mapping[str, Any], ...]:
    row = _load_exact_json(
        path,
        frozenset({"schema_version", "repositories"}),
        "REPOSITORY_SNAPSHOT_SCHEMA_INVALID",
    )
    repositories = row.get("repositories")
    if row.get("schema_version") != 1 or not isinstance(repositories, list):
        raise RuntimeError("REPOSITORY_SNAPSHOT_SCHEMA_INVALID")
    expected_keys = {"canonical_repository", "github_node_id", "pinned_tip", "snapshot_sha256"}
    normalized: list[Mapping[str, Any]] = []
    for item in repositories:
        if not isinstance(item, dict) or set(item) != expected_keys:
            raise RuntimeError("REPOSITORY_SNAPSHOT_SCHEMA_INVALID")
        canonical = item.get("canonical_repository")
        node = item.get("github_node_id")
        tip = item.get("pinned_tip")
        snapshot = item.get("snapshot_sha256")
        if (
            not isinstance(canonical, str)
            or len(canonical.split("/")) != 2
            or any(not part for part in canonical.split("/"))
            or not isinstance(node, str)
            or not node
            or not _SHA1.fullmatch(str(tip))
            or not _SHA256.fullmatch(str(snapshot))
        ):
            raise RuntimeError("REPOSITORY_SNAPSHOT_SCHEMA_INVALID")
        normalized.append(item)
    ordered = tuple(
        sorted(
            normalized,
            key=lambda item: (str(item["github_node_id"]), str(item["canonical_repository"])),
        )
    )
    if tuple(normalized) != ordered or len(
        {str(item["github_node_id"]) for item in ordered}
    ) != len(ordered):
        raise RuntimeError("REPOSITORY_SNAPSHOT_NOT_CANONICAL")
    return ordered


def _parse_ref_resolution_ledger(
    path: Path,
    *,
    source_manifest: Sequence[Mapping[str, Any]],
    source_tree_sha256: str,
) -> tuple[Mapping[str, str], ...]:
    row = _load_exact_json(
        path,
        frozenset({"schema_version", "resolutions"}),
        "REF_RESOLUTION_LEDGER_SCHEMA_INVALID",
    )
    resolutions = row.get("resolutions")
    if row.get("schema_version") != 1 or not isinstance(resolutions, list):
        raise RuntimeError("REF_RESOLUTION_LEDGER_SCHEMA_INVALID")
    result: list[Mapping[str, str]] = []
    order: list[tuple[str, str, str]] = []
    for item in resolutions:
        expected_keys = {
            "requested_repository",
            "canonical_repository",
            "github_node_id",
            "requested_ref",
            "resolved_sha",
            "response_record_id",
            "response_body_sha256",
            "snapshot_sha256",
            "evidence_manifest",
        }
        if not isinstance(item, dict) or set(item) != expected_keys:
            raise RuntimeError("REF_RESOLUTION_LEDGER_SCHEMA_INVALID")
        evidence_path = _safe_reference(path.parent.parent, item["evidence_manifest"])
        evidence = _load_exact_json(
            evidence_path,
            frozenset(
                {
                    "schema_version",
                    "requested_repository",
                    "canonical_repository",
                    "github_node_id",
                    "requested_ref",
                    "namespace",
                    "resolved_sha",
                    "response_receipts",
                    "response_record_id",
                    "response_body_sha256",
                    "acquisition_manifest",
                    "snapshot_sha256",
                }
            ),
            "REF_RESOLUTION_EVIDENCE_SCHEMA_INVALID",
        )
        for key in expected_keys - {"evidence_manifest"}:
            if evidence.get(key) != item.get(key):
                raise RuntimeError("REF_RESOLUTION_EVIDENCE_RECONCILIATION_FAILED")
        receipts = evidence.get("response_receipts")
        if not isinstance(receipts, list) or (
            not receipts and evidence.get("namespace") != "exact_sha"
        ):
            raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
        normalized_receipts: list[dict[str, str]] = []
        for receipt in receipts:
            if not isinstance(receipt, dict) or set(receipt) != {
                "record_id",
                "body_sha256",
                "path",
            }:
                raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
            normalized_receipt = {key: str(receipt[key]) for key in receipt}
            record_id = normalized_receipt["record_id"]
            body_sha256 = normalized_receipt["body_sha256"]
            if not _SHA256.fullmatch(record_id) or not _SHA256.fullmatch(body_sha256):
                raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
            body_path = path.parent / "github-responses/raw" / f"{record_id}.body"
            request_path = path.parent / "github-responses/requests" / f"{record_id}.json"
            if (
                not body_path.is_file()
                or body_path.is_symlink()
                or _file_hash(body_path) != body_sha256
                or not request_path.is_file()
                or request_path.is_symlink()
            ):
                raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
            request_row = json.loads(request_path.read_text(encoding="utf-8"))
            if (
                not isinstance(request_row, dict)
                or request_row.get("record_id") != record_id
                or request_row.get("body_sha256") != body_sha256
            ):
                raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
            normalized_receipts.append(normalized_receipt)
        if evidence.get("response_record_id") != _hash(normalized_receipts) or evidence.get(
            "response_body_sha256"
        ) != _hash([receipt["body_sha256"] for receipt in normalized_receipts]):
            raise RuntimeError("REF_RESOLUTION_RECEIPTS_INVALID")
        acquisition_path = _safe_reference(path.parent, evidence["acquisition_manifest"])
        acquisition = json.loads(acquisition_path.read_text(encoding="utf-8"))
        source_payload = {
            "requested_repository": evidence["requested_repository"],
            "canonical_repository": evidence["canonical_repository"],
            "github_node_id": evidence["github_node_id"],
            "requested_ref": evidence["requested_ref"],
            "namespace": evidence["namespace"],
            "resolved_sha": evidence["resolved_sha"],
            "response_receipts": receipts,
        }
        expected_files = {
            str(source["path"]): str(source["sha256"]) for source in source_manifest
        }
        methodology_sha256 = expected_files.get("configs/revision_v1/methodology.yaml")
        provenance = acquisition.get("code_provenance") if isinstance(acquisition, dict) else None
        if (
            not isinstance(acquisition, dict)
            or acquisition.get("state") != "COMPLETE"
            or acquisition.get("github_node_id") != item["github_node_id"]
            or acquisition.get("canonical_repository") != item["canonical_repository"]
            or acquisition.get("pinned_default_tip_sha") != item["resolved_sha"]
            or acquisition.get("resolved_tip") != item["resolved_sha"]
            or acquisition.get("source_snapshot_sha256") != _hash(source_payload)
            or acquisition.get("methodology_sha256") != methodology_sha256
            or not isinstance(provenance, dict)
            or provenance.get("executed_source_files_sha256") != expected_files
            or provenance.get("executed_source_bundle_sha256") != source_tree_sha256
        ):
            raise RuntimeError("REF_RESOLUTION_ACQUISITION_MISMATCH")
        normalized = {
            key: str(item[key]) for key in expected_keys if key != "evidence_manifest"
        }
        order.append(
            (
                normalized["canonical_repository"],
                normalized["requested_ref"],
                normalized["resolved_sha"],
            )
        )
        result.append(normalized)
    if order != sorted(order) or len(order) != len(set(order)):
        raise RuntimeError("REF_RESOLUTION_LEDGER_NOT_CANONICAL")
    return tuple(result)


def _validate_packaged_run_inventory(path: Path, run_root: Path, run_id: str) -> None:
    row = _load_exact_json(
        path,
        frozenset({"schema_version", "run_id", "files", "inventory_sha256"}),
        "STATIC_RUN_INVENTORY_SCHEMA_INVALID",
    )
    files = row.get("files")
    if row.get("schema_version") != 1 or row.get("run_id") != run_id or not isinstance(files, list):
        raise RuntimeError("STATIC_RUN_INVENTORY_SCHEMA_INVALID")
    normalized: list[dict[str, str]] = []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
            raise RuntimeError("STATIC_RUN_INVENTORY_SCHEMA_INVALID")
        relative = item.get("path")
        digest = item.get("sha256")
        if not isinstance(relative, str) or not _SHA256.fullmatch(str(digest)):
            raise RuntimeError("STATIC_RUN_INVENTORY_SCHEMA_INVALID")
        pure = PurePosixPath(relative)
        if pure.is_absolute() or ".." in pure.parts:
            raise RuntimeError("STATIC_RUN_INVENTORY_SCHEMA_INVALID")
        normalized.append({"path": relative, "sha256": str(digest)})
    if normalized != sorted(normalized, key=lambda item: item["path"]) or len(
        {item["path"] for item in normalized}
    ) != len(normalized):
        raise RuntimeError("STATIC_RUN_INVENTORY_NOT_CANONICAL")
    if row.get("inventory_sha256") != _hash(normalized):
        raise RuntimeError("STATIC_RUN_INVENTORY_HASH_MISMATCH")
    if _tree_inventory(run_root) != normalized:
        raise RuntimeError("STATIC_RUN_INVENTORY_MISMATCH")


def _parse_acquisition(
    path: Path,
    *,
    candidate_sha256: str,
    repository_sha256: str,
    candidate_node_ids: Sequence[str],
    repositories: Sequence[Mapping[str, Any]],
    evidence_root: Path,
    source_manifest: Sequence[Mapping[str, Any]],
    source_tree_sha256: str,
) -> None:
    row = _load_exact_json(
        path,
        frozenset(
            {
                "schema_version",
                "state",
                "candidate_snapshot_sha256",
                "repository_snapshot_sha256",
                "acquired_repository_node_ids",
                "acquisition_provenance",
            }
        ),
        "ACQUISITION_LEDGER_SCHEMA_INVALID",
    )
    expected_nodes = sorted(set(candidate_node_ids))
    repository_nodes = sorted(str(item["github_node_id"]) for item in repositories)
    if (
        row.get("schema_version") != 1
        or row.get("state") != "COMPLETE"
        or row.get("candidate_snapshot_sha256") != candidate_sha256
        or row.get("repository_snapshot_sha256") != repository_sha256
        or row.get("acquired_repository_node_ids") != expected_nodes
        or repository_nodes != expected_nodes
    ):
        raise RuntimeError("ACQUISITION_LEDGER_RECONCILIATION_FAILED")
    provenance_path = _safe_reference(evidence_root, row["acquisition_provenance"])
    _parse_acquisition_provenance(
        provenance_path,
        candidate_node_ids=expected_nodes,
        repositories=repositories,
        source_manifest=source_manifest,
        source_tree_sha256=source_tree_sha256,
    )


def _parse_acquisition_provenance(
    path: Path,
    *,
    candidate_node_ids: Sequence[str],
    repositories: Sequence[Mapping[str, Any]],
    source_manifest: Sequence[Mapping[str, Any]],
    source_tree_sha256: str,
) -> None:
    row = _load_exact_json(
        path,
        frozenset(
            {
                "schema_version",
                "state",
                "run_id",
                "source_snapshot_sha256",
                "methodology_sha256",
                "code_provenance",
                "candidate_repositories",
                "repository_records",
                "evidence_inventory",
                "evidence_inventory_sha256",
            }
        ),
        "ACQUISITION_PROVENANCE_SCHEMA_INVALID",
    )
    if row.get("schema_version") != 1 or row.get("state") != "COMPLETE":
        raise RuntimeError("ACQUISITION_PROVENANCE_INCOMPLETE")
    run_id = row.get("run_id")
    candidates = row.get("candidate_repositories")
    records = row.get("repository_records")
    inventory = row.get("evidence_inventory")
    if (
        not isinstance(run_id, str)
        or not _SAFE_ID.fullmatch(run_id)
        or not isinstance(candidates, list)
        or not isinstance(records, list)
        or not isinstance(inventory, list)
    ):
        raise RuntimeError("ACQUISITION_PROVENANCE_SCHEMA_INVALID")
    candidate_nodes = [
        str(item.get("github_node_id"))
        for item in candidates
        if isinstance(item, dict)
        and set(item) == {"github_node_id", "requested_repository"}
        and isinstance(item.get("github_node_id"), str)
        and isinstance(item.get("requested_repository"), str)
    ]
    if len(candidate_nodes) != len(candidates) or candidate_nodes != list(candidate_node_ids):
        raise RuntimeError("ACQUISITION_PROVENANCE_CANDIDATE_MISMATCH")
    if candidates != sorted(candidates, key=lambda item: str(item["github_node_id"])):
        raise RuntimeError("ACQUISITION_PROVENANCE_CANDIDATE_MISMATCH")
    try:
        normalized_requested = {
            str(item["github_node_id"]): normalize_github_repository(
                str(item["requested_repository"])
            )
            for item in candidates
        }
    except ValueError as exception:
        raise RuntimeError("ACQUISITION_PROVENANCE_CANDIDATE_MISMATCH") from exception
    expected_source_snapshot_sha256 = _hash(candidates)
    if row.get("source_snapshot_sha256") != expected_source_snapshot_sha256:
        raise RuntimeError("ACQUISITION_SOURCE_SNAPSHOT_HASH_MISMATCH")
    expected_by_node = {str(item["github_node_id"]): item for item in repositories}
    observed_nodes: list[str] = []
    for item in records:
        if not isinstance(item, dict) or set(item) != {
            "canonical_repository",
            "github_node_id",
            "pinned_tip",
            "snapshot_sha256",
            "acquisition_manifest",
        }:
            raise RuntimeError("ACQUISITION_PROVENANCE_SCHEMA_INVALID")
        node = str(item["github_node_id"])
        expected = expected_by_node.get(node)
        if expected is None or any(
            item.get(key) != expected.get(expected_key)
            for key, expected_key in (
                ("canonical_repository", "canonical_repository"),
                ("pinned_tip", "pinned_tip"),
                ("snapshot_sha256", "snapshot_sha256"),
            )
        ):
            raise RuntimeError("ACQUISITION_PROVENANCE_REPOSITORY_MISMATCH")
        if normalize_github_repository(str(item["canonical_repository"])) != normalized_requested[
            node
        ]:
            raise RuntimeError("ACQUISITION_PROVENANCE_REPOSITORY_MISMATCH")
        manifest_path = _safe_reference(path.parent, item["acquisition_manifest"])
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (
            not isinstance(manifest, dict)
            or manifest.get("schema_version") != 3
            or manifest.get("run_id") != run_id
            or manifest.get("state") != "COMPLETE"
            or manifest.get("github_node_id") != node
            or manifest.get("canonical_repository") != item["canonical_repository"]
            or manifest.get("pinned_default_tip_sha") != item["pinned_tip"]
            or manifest.get("resolved_tip") != item["pinned_tip"]
            or manifest.get("source_snapshot_sha256") != row.get("source_snapshot_sha256")
            or manifest.get("methodology_sha256") != row.get("methodology_sha256")
            or manifest.get("code_provenance") != row.get("code_provenance")
        ):
            raise RuntimeError("ACQUISITION_MANIFEST_RECONCILIATION_FAILED")
        observed_nodes.append(node)
    if observed_nodes != sorted(observed_nodes) or observed_nodes != list(candidate_node_ids):
        raise RuntimeError("ACQUISITION_PROVENANCE_REPOSITORY_MISMATCH")
    provenance = row.get("code_provenance")
    if not isinstance(provenance, dict):
        raise RuntimeError("ACQUISITION_SOURCE_CLOSURE_INVALID")
    files = provenance.get("executed_source_files_sha256")
    expected_files = {str(item["path"]): str(item["sha256"]) for item in source_manifest}
    methodology_sha256 = expected_files.get("configs/revision_v1/methodology.yaml")
    if (
        files != expected_files
        or provenance.get("executed_source_bundle_sha256") != source_tree_sha256
        or methodology_sha256 is None
        or row.get("methodology_sha256") != methodology_sha256
    ):
        raise RuntimeError("ACQUISITION_SOURCE_CLOSURE_INVALID")
    normalized_inventory: list[dict[str, str]] = []
    for item in inventory:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
            raise RuntimeError("ACQUISITION_EVIDENCE_INVENTORY_INVALID")
        relative = item.get("path")
        digest = item.get("sha256")
        if not isinstance(relative, str) or not _SHA256.fullmatch(str(digest)):
            raise RuntimeError("ACQUISITION_EVIDENCE_INVENTORY_INVALID")
        normalized_inventory.append({"path": relative, "sha256": str(digest)})
    if (
        normalized_inventory != sorted(normalized_inventory, key=lambda item: item["path"])
        or row.get("evidence_inventory_sha256") != _hash(normalized_inventory)
    ):
        raise RuntimeError("ACQUISITION_EVIDENCE_INVENTORY_INVALID")
    actual_inventory = [
        item
        for item in _tree_inventory(path.parent, require_nonempty=False)
        if item["path"] != path.name
    ]
    if actual_inventory != normalized_inventory:
        raise RuntimeError("ACQUISITION_EVIDENCE_INVENTORY_MISMATCH")


def _parse_verification(
    path: Path,
    *,
    candidate_node_ids: Sequence[str],
    input_coordinates: Sequence[VerifiedCoordinate],
) -> None:
    row = _load_exact_json(
        path,
        frozenset({"schema_version", "verified", "unresolved"}),
        "VERIFICATION_LEDGER_SCHEMA_INVALID",
    )
    verified = row.get("verified")
    unresolved = row.get("unresolved")
    if row.get("schema_version") != 1 or not isinstance(verified, list) or unresolved != []:
        raise RuntimeError("VERIFICATION_LEDGER_INCOMPLETE")
    coordinate_keys = {
        list(item.coordinate_key)[0] + "\0" + list(item.coordinate_key)[1]
        for item in input_coordinates
    }
    candidates = set(candidate_node_ids)
    observed: set[tuple[str, str, str]] = set()
    for item in verified:
        if not isinstance(item, dict) or set(item) != {
            "repository_node_id",
            "workflow_path",
            "coordinate_key",
            "evidence_blob_sha256",
            "invocation_chains",
        }:
            raise RuntimeError("VERIFICATION_LEDGER_SCHEMA_INVALID")
        key_raw = item.get("coordinate_key")
        if not isinstance(key_raw, list) or len(key_raw) != 2:
            raise RuntimeError("VERIFICATION_LEDGER_SCHEMA_INVALID")
        key = str(key_raw[0]) + "\0" + str(key_raw[1])
        node = str(item.get("repository_node_id"))
        path_value = str(item.get("workflow_path"))
        if node not in candidates or key not in coordinate_keys or not path_value:
            raise RuntimeError("VERIFICATION_LEDGER_RECONCILIATION_FAILED")
        if not _SHA256.fullmatch(str(item.get("evidence_blob_sha256"))):
            raise RuntimeError("VERIFICATION_LEDGER_SCHEMA_INVALID")
        chains = item.get("invocation_chains")
        if not isinstance(chains, list) or not chains:
            raise RuntimeError("VERIFICATION_LEDGER_SCHEMA_INVALID")
        observed.add((node, path_value, key))
    if len(observed) != len(verified):
        raise RuntimeError("VERIFICATION_LEDGER_NOT_CANONICAL")
    if {item[0] for item in observed} != candidates:
        raise RuntimeError("VERIFICATION_LEDGER_RECONCILIATION_FAILED")


def validate_fixed_point_composite(
    *,
    composite_manifest: Path,
    evidence_root: Path,
    static_run_manifest_sha256: str,
    base_config: DiscoveryConfig | None = None,
    repository_root: Path | None = None,
) -> ValidatedComposite:
    """Validate immutable child chaining and the terminal coordinate fixed point."""
    manifest = json.loads(composite_manifest.read_text(encoding="utf-8"))
    if (
        set(manifest)
        != {
            "schema_version",
            "status",
            "static_run",
            "ready_source_snapshot",
            "initial_repository_snapshot",
            "ref_resolution_ledger",
            "seed_manifest",
            "iterations",
            "terminal_coordinate_sha256",
            "outputs",
            "source_manifest",
            "source_tree_sha256",
            "invocation",
        }
        or manifest.get("schema_version") != 1
    ):
        raise RuntimeError("COMPOSITE_MANIFEST_SCHEMA_INVALID")
    if manifest.get("status") != "DISCOVERY_FIXED_POINT":
        raise RuntimeError("DISCOVERY_COMPOSITE_INCOMPLETE")
    static_reference = manifest["static_run"]
    static_path = _safe_reference(
        evidence_root,
        static_reference,
        extra_keys=frozenset({"cache_root", "run_id", "inventory"}),
    )
    if _file_hash(static_path) != static_run_manifest_sha256:
        raise RuntimeError("STATIC_RUN_BINDING_MISMATCH")
    static_cache_raw = static_reference.get("cache_root")
    static_run_id = static_reference.get("run_id")
    if (
        not isinstance(static_cache_raw, str)
        or not isinstance(static_run_id, str)
        or not _SAFE_ID.fullmatch(static_run_id)
    ):
        raise RuntimeError("STATIC_RUN_REFERENCE_INVALID")
    static_cache_relative = PurePosixPath(static_cache_raw)
    if static_cache_relative.is_absolute() or ".." in static_cache_relative.parts:
        raise RuntimeError("STATIC_RUN_REFERENCE_INVALID")
    static_cache_root = (evidence_root / Path(*static_cache_relative.parts)).resolve()
    expected_static_path = static_cache_root / "runs" / static_run_id / "run_manifest.json"
    if static_path != expected_static_path.resolve():
        raise RuntimeError("STATIC_RUN_CACHE_BINDING_MISMATCH")
    inventory_reference = static_reference.get("inventory")
    inventory_path = _safe_reference(evidence_root, inventory_reference)
    _validate_packaged_run_inventory(inventory_path, expected_static_path.parent, static_run_id)
    if base_config is None:
        raise RuntimeError("BASE_CONFIG_REQUIRED_FOR_STRICT_COMPOSITE_REPLAY")
    from sbomtrail.revision.discovery_run_diagnostics import validate_discovery_run

    validated_static = validate_discovery_run(
        config=base_config,
        cache_root=static_cache_root,
        run_id=static_run_id,
    )
    if validated_static.run_manifest_sha256 != static_run_manifest_sha256:
        raise RuntimeError("STATIC_RUN_REPLAY_MISMATCH")
    outputs = manifest.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {"candidate_identities.parquet"}:
        raise RuntimeError("COMPOSITE_OUTPUT_INVENTORY_INVALID")
    candidate_identity_path = _safe_reference(
        evidence_root, outputs["candidate_identities.parquet"]
    )
    if not pq.read_schema(candidate_identity_path).equals(
        CANDIDATE_IDENTITY_SCHEMA, check_metadata=False
    ):
        raise RuntimeError("CANDIDATE_IDENTITY_SCHEMA_INVALID")
    ready_source_path = _safe_reference(evidence_root, manifest["ready_source_snapshot"])
    ready_repositories = _parse_ready_source_snapshot(ready_source_path)
    initial_repository_path = _safe_reference(
        evidence_root, manifest["initial_repository_snapshot"]
    )
    initial_repositories = _parse_repository_snapshot(initial_repository_path)
    ref_resolution_path = _safe_reference(evidence_root, manifest["ref_resolution_ledger"])
    ref_resolutions = _parse_ref_resolution_ledger(
        ref_resolution_path,
        source_manifest=manifest["source_manifest"],
        source_tree_sha256=str(manifest["source_tree_sha256"]),
    )
    _reconcile_initial_repository_universe(
        initial_repositories=initial_repositories,
        ready_repositories=ready_repositories,
        static_queries=validated_static.queries,
    )
    repositories_by_node: dict[str, Mapping[str, Any]] = {
        str(item["github_node_id"]): item for item in initial_repositories
    }
    for resolution in ref_resolutions:
        initial = repositories_by_node.get(resolution["github_node_id"])
        resolved_repository = {
            "canonical_repository": resolution["canonical_repository"],
            "github_node_id": resolution["github_node_id"],
            "pinned_tip": resolution["resolved_sha"],
            "snapshot_sha256": resolution["snapshot_sha256"],
        }
        if initial is None:
            repositories_by_node[resolution["github_node_id"]] = resolved_repository
        elif initial["canonical_repository"] != resolution["canonical_repository"]:
            raise RuntimeError("REF_RESOLUTION_REPOSITORY_UNIVERSE_MISMATCH")
    seed_path = _safe_reference(evidence_root, manifest["seed_manifest"])
    invocation_path = _safe_reference(evidence_root, manifest["invocation"])
    invocation = validate_invocation(
        invocation_path,
        repository_root=(repository_root or Path.cwd()).resolve(),
    )
    source_manifest = manifest.get("source_manifest")
    if (
        source_manifest != invocation.get("source_manifest")
        or manifest.get("source_tree_sha256") != invocation.get("source_tree_sha256")
        or manifest.get("source_tree_sha256") != _hash(source_manifest)
    ):
        raise RuntimeError("COMPOSITE_SOURCE_CLOSURE_INVALID")
    if (
        validated_static.identity.config_sha256 != base_config.sha256
        or validated_static.identity.source_tree_sha256 != manifest.get("source_tree_sha256")
    ):
        raise RuntimeError("STATIC_RUN_TOP_PROVENANCE_MISMATCH")
    top_invocation_sha256 = _file_hash(invocation_path)
    seed_coordinates, seed_unresolved, seed_config, seed_source = _parse_coordinate_ledger(
        seed_path
    )
    if (
        seed_unresolved
        or seed_source != manifest.get("source_tree_sha256")
        or (base_config is not None and seed_config != base_config.sha256)
    ):
        raise RuntimeError("SEED_COORDINATE_LEDGER_INVALID")
    initial_nodes = set(repositories_by_node)
    if any(item.github_node_id not in initial_nodes for item in seed_coordinates):
        raise RuntimeError("SEED_REPOSITORY_UNIVERSE_MISMATCH")
    preceding_hash = _file_hash(seed_path)
    known: dict[tuple[str, str], VerifiedCoordinate] = {
        item.coordinate_key: item for item in seed_coordinates
    }
    queried: set[tuple[str, str]] = set()
    expected_inputs = seed_coordinates
    iterations = manifest.get("iterations")
    if not isinstance(iterations, list):
        raise RuntimeError("COMPOSITE_ITERATION_INVENTORY_INVALID")
    fixed_point_seen = not iterations and not seed_coordinates
    dynamic_queries: list[QueryRetrieval] = []
    dynamic_query_iterations: dict[str, int] = {}
    for expected_number, reference in enumerate(iterations, start=1):
        path = _safe_reference(evidence_root, reference)
        row = _load_exact_json(
            path,
            frozenset(
                {
                    "schema_version",
                    "status",
                    "iteration",
                    "identity_sha256",
                    "preceding_manifest_sha256",
                    "input_coordinates",
                    "dynamic_query_manifest",
                    "verified_coordinate_ledger_sha256",
                    "candidate_snapshot_sha256",
                    "repository_snapshot_sha256",
                    "config_sha256",
                    "source_tree_sha256",
                    "invocation_sha256",
                    "dynamic_run_manifest",
                    "acquisition_manifest",
                    "verification_ledger",
                    "coordinate_ledger",
                    "candidate_snapshot",
                    "repository_snapshot",
                    "invocation",
                    "output_coordinates",
                    "unresolved",
                    "fixed_point",
                }
            ),
            "COMPOSITE_ITERATION_SCHEMA_INVALID",
        )
        if row.get("schema_version") != 1 or row.get("iteration") != expected_number:
            raise RuntimeError("COMPOSITE_ITERATION_SCHEMA_INVALID")
        if row.get("preceding_manifest_sha256") != preceding_hash:
            raise RuntimeError("COMPOSITE_ITERATION_CHAIN_INVALID")
        if row.get("status") != "ITERATION_COMPLETE" or row.get("unresolved") != []:
            raise RuntimeError("DISCOVERY_COMPOSITE_INCOMPLETE")
        if (
            row.get("source_tree_sha256") != manifest.get("source_tree_sha256")
            or row.get("invocation_sha256") != top_invocation_sha256
            or row.get("invocation") != manifest.get("invocation")
        ):
            raise RuntimeError("COMPOSITE_ITERATION_TOP_PROVENANCE_MISMATCH")
        if base_config is not None and row.get("config_sha256") != base_config.sha256:
            raise RuntimeError("COMPOSITE_ITERATION_CONFIG_MISMATCH")
        try:
            input_rows = tuple(_coordinate_from_mapping(item) for item in row["input_coordinates"])
            output_rows = tuple(
                _coordinate_from_mapping(item) for item in row["output_coordinates"]
            )
        except (KeyError, TypeError, ValueError) as exception:
            raise RuntimeError("COMPOSITE_ITERATION_COORDINATE_INVALID") from exception
        if input_rows != tuple(sorted(input_rows)) or output_rows != tuple(sorted(output_rows)):
            raise RuntimeError("COMPOSITE_ITERATION_COORDINATE_NOT_CANONICAL")
        if input_rows != expected_inputs:
            raise RuntimeError("ITERATION_INPUT_COORDINATE_MISMATCH")
        if row.get("dynamic_query_manifest") != list(dynamic_query_manifest(input_rows)):
            raise RuntimeError("DYNAMIC_QUERY_MANIFEST_MISMATCH")
        reconstructed_identity = IterationIdentity(
            iteration=expected_number,
            preceding_manifest_sha256=preceding_hash,
            input_coordinates=tuple(sorted(input_rows)),
            dynamic_queries=dynamic_query_manifest(input_rows),
            verified_coordinate_ledger_sha256=str(row.get("verified_coordinate_ledger_sha256")),
            candidate_snapshot_sha256=str(row.get("candidate_snapshot_sha256")),
            repository_snapshot_sha256=str(row.get("repository_snapshot_sha256")),
            config_sha256=str(row.get("config_sha256")),
            source_tree_sha256=str(row.get("source_tree_sha256")),
            invocation_sha256=str(row.get("invocation_sha256")),
        )
        if row.get("identity_sha256") != reconstructed_identity.identity_sha256:
            raise RuntimeError("COMPOSITE_ITERATION_IDENTITY_MISMATCH")
        reference_bindings = {
            "coordinate_ledger": "verified_coordinate_ledger_sha256",
            "candidate_snapshot": "candidate_snapshot_sha256",
            "repository_snapshot": "repository_snapshot_sha256",
            "invocation": "invocation_sha256",
        }
        if any(not isinstance(row[key], dict) for key in reference_bindings):
            raise RuntimeError("COMPOSITE_ITERATION_REFERENCE_BINDING_MISMATCH")
        if any(
            row[key].get("sha256") != row.get(field) for key, field in reference_bindings.items()
        ):
            raise RuntimeError("COMPOSITE_ITERATION_REFERENCE_BINDING_MISMATCH")
        coordinate_path = _safe_reference(evidence_root, row["coordinate_ledger"])
        ledger_coordinates, ledger_unresolved, ledger_config, ledger_source = (
            _parse_coordinate_ledger(coordinate_path)
        )
        if (
            ledger_coordinates != output_rows
            or ledger_unresolved
            or ledger_config != row.get("config_sha256")
            or ledger_source != row.get("source_tree_sha256")
        ):
            raise RuntimeError("COORDINATE_LEDGER_RECONCILIATION_FAILED")
        candidate_path = _safe_reference(evidence_root, row["candidate_snapshot"])
        repository_path = _safe_reference(evidence_root, row["repository_snapshot"])
        acquisition_path = _safe_reference(evidence_root, row["acquisition_manifest"])
        verification_path = _safe_reference(evidence_root, row["verification_ledger"])
        child_invocation_path = _safe_reference(evidence_root, row["invocation"])
        if child_invocation_path != invocation_path:
            raise RuntimeError("COMPOSITE_ITERATION_TOP_PROVENANCE_MISMATCH")
        validated_iteration_queries: tuple[QueryRetrieval, ...] = ()
        dynamic_reference = row["dynamic_run_manifest"]
        if not isinstance(dynamic_reference, dict):
            raise RuntimeError("DYNAMIC_RUN_REFERENCE_INVALID")
        dynamic_path = _safe_reference(
            evidence_root,
            dynamic_reference,
            extra_keys=frozenset({"cache_root", "run_id"}),
        )
        cache_root_raw = dynamic_reference.get("cache_root")
        run_id = dynamic_reference.get("run_id")
        if not isinstance(cache_root_raw, str) or not isinstance(run_id, str) or not run_id:
            raise RuntimeError("DYNAMIC_RUN_REFERENCE_INVALID")
        cache_relative = PurePosixPath(cache_root_raw)
        if cache_relative.is_absolute() or ".." in cache_relative.parts:
            raise RuntimeError("DYNAMIC_CACHE_ROOT_INVALID")
        dynamic_cache_root = (evidence_root / Path(*cache_relative.parts)).resolve()
        try:
            dynamic_cache_root.relative_to(evidence_root.resolve())
        except ValueError as exception:
            raise RuntimeError("DYNAMIC_CACHE_ROOT_INVALID") from exception
        expected_dynamic_path = dynamic_cache_root / "runs" / run_id / "run_manifest.json"
        if dynamic_path != expected_dynamic_path.resolve():
            raise RuntimeError("DYNAMIC_RUN_CACHE_BINDING_MISMATCH")
        if base_config is not None:
            from sbomtrail.revision.discovery_run_diagnostics import (
                validate_discovery_run,
            )

            dynamic_config = dynamic_discovery_config(base_config, input_rows)
            validated_dynamic = validate_discovery_run(
                config=dynamic_config,
                cache_root=dynamic_cache_root,
                run_id=run_id,
            )
            if validated_dynamic.identity.config_sha256 != row.get(
                "config_sha256"
            ) or validated_dynamic.identity.source_tree_sha256 != row.get("source_tree_sha256"):
                raise RuntimeError("DYNAMIC_RUN_TOP_PROVENANCE_MISMATCH")
            if validated_dynamic.run_manifest_sha256 != row["dynamic_run_manifest"].get("sha256"):
                raise RuntimeError("DYNAMIC_RUN_REPLAY_MISMATCH")
            dynamic_queries.extend(validated_dynamic.queries)
            validated_iteration_queries = validated_dynamic.queries
            for query in validated_dynamic.queries:
                if query.query_id in dynamic_query_iterations:
                    raise RuntimeError("DYNAMIC_QUERY_EXECUTED_MORE_THAN_ONCE")
                dynamic_query_iterations[query.query_id] = expected_number
        else:
            raise RuntimeError("BASE_CONFIG_REQUIRED_FOR_STRICT_COMPOSITE_REPLAY")
        candidate_nodes = _parse_candidate_snapshot(
            candidate_path,
            validated_iteration_queries,
            str(dynamic_reference.get("sha256")),
        )
        repository_rows = _parse_repository_snapshot(repository_path)
        for repository_row in repository_rows:
            node = str(repository_row["github_node_id"])
            previous_repository = repositories_by_node.get(node)
            if previous_repository is not None and previous_repository != repository_row:
                raise RuntimeError("REPOSITORY_SNAPSHOT_CONTRADICTION")
            repositories_by_node[node] = repository_row
        _parse_acquisition(
            acquisition_path,
            candidate_sha256=_file_hash(candidate_path),
            repository_sha256=_file_hash(repository_path),
            candidate_node_ids=candidate_nodes,
            repositories=repository_rows,
            evidence_root=evidence_root,
            source_manifest=source_manifest,
            source_tree_sha256=str(manifest.get("source_tree_sha256")),
        )
        _parse_verification(
            verification_path,
            candidate_node_ids=candidate_nodes,
            input_coordinates=input_rows,
        )
        input_keys = {coordinate.coordinate_key for coordinate in input_rows}
        if len(input_keys) != len(input_rows) or queried & input_keys:
            raise RuntimeError("DYNAMIC_COORDINATE_EXECUTED_MORE_THAN_ONCE")
        queried.update(input_keys)
        for coordinate in input_rows:
            prior = known.get(coordinate.coordinate_key)
            if prior is not None and prior != coordinate:
                raise RuntimeError("COORDINATE_EVIDENCE_CONTRADICTION")
            known[coordinate.coordinate_key] = coordinate
        new = {
            coordinate.coordinate_key: coordinate
            for coordinate in output_rows
            if coordinate.coordinate_key not in known
        }
        for coordinate in output_rows:
            prior = known.get(coordinate.coordinate_key)
            if prior is not None and prior != coordinate:
                raise RuntimeError("COORDINATE_EVIDENCE_CONTRADICTION")
            known[coordinate.coordinate_key] = coordinate
        fixed_point = bool(row.get("fixed_point"))
        if fixed_point != (not new):
            raise RuntimeError("FIXED_POINT_PROOF_INVALID")
        if fixed_point and expected_number != len(iterations):
            raise RuntimeError("PREMATURE_FIXED_POINT")
        expected_inputs = tuple(sorted(new.values()))
        fixed_point_seen = fixed_point_seen or fixed_point
        preceding_hash = _file_hash(path)
    if not fixed_point_seen:
        raise RuntimeError("FIXED_POINT_PROOF_MISSING")
    coordinates = tuple(sorted(known.values()))
    if manifest.get("terminal_coordinate_sha256") != _hash([asdict(row) for row in coordinates]):
        raise RuntimeError("TERMINAL_COORDINATE_HASH_MISMATCH")
    expected_candidate_table = candidate_identity_table(
        queries=(*validated_static.queries, *dynamic_queries),
        repositories=tuple(repositories_by_node[node] for node in sorted(repositories_by_node)),
        ready_repositories=ready_repositories,
        dynamic_query_iterations=dynamic_query_iterations,
    )
    if pq.read_table(candidate_identity_path).to_pylist() != expected_candidate_table.to_pylist():
        raise RuntimeError("CANDIDATE_IDENTITY_RECONCILIATION_FAILED")
    return ValidatedComposite(
        _file_hash(composite_manifest),
        coordinates,
        len(iterations),
        tuple(dynamic_queries),
        tuple(
            repositories_by_node[node]
            for node in sorted(repositories_by_node)
        ),
        candidate_identity_path,
        ready_repositories,
        tuple(sorted(dynamic_query_iterations.items())),
    )


def atomic_publish_directory(destination: Path, files: Mapping[str, bytes]) -> dict[str, str]:
    """Publish a deterministic package once with one directory rename."""
    if destination.exists():
        raise RuntimeError(f"output destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
    try:
        hashes: dict[str, str] = {}
        for relative, content in sorted(files.items()):
            path = staging / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            hashes[relative] = hashlib.sha256(content).hexdigest()
        os.rename(staging, destination)
        return hashes
    finally:
        if staging.exists():
            for path in sorted(staging.rglob("*"), reverse=True):
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
            staging.rmdir()
