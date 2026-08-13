"""Immutable, resumable acquisition of pinned public-repository Git histories.

The acquisition contract deliberately fetches one exact default-tip commit into
one private ref.  No depth option is used.  Blobs remain promisor objects until
scientific code explicitly examines them; every examined object must then pass
an object-resolution check before a case can be classified as complete.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from sbomtrail.io import sha256_file

_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_SAFE_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class AcquisitionState(StrEnum):
    """Whether the acquired history may support scientific classification."""

    COMPLETE = "COMPLETE"
    INDETERMINATE = "INDETERMINATE"


class AcquisitionFailure(StrEnum):
    """Stable reason codes for incomplete local-Git acquisition."""

    INVALID_REQUEST = "INVALID_REQUEST"
    CACHE_IDENTITY_COLLISION = "CACHE_IDENTITY_COLLISION"
    REPOSITORY_INITIALIZATION_FAILED = "REPOSITORY_INITIALIZATION_FAILED"
    REMOTE_CONFIGURATION_FAILED = "REMOTE_CONFIGURATION_FAILED"
    FETCH_FAILED = "FETCH_FAILED"
    PINNED_TIP_DOES_NOT_RESOLVE = "PINNED_TIP_DOES_NOT_RESOLVE"
    PINNED_TIP_MISMATCH = "PINNED_TIP_MISMATCH"
    SHALLOW_REPOSITORY = "SHALLOW_REPOSITORY"
    ANCESTRY_ENUMERATION_FAILED = "ANCESTRY_ENUMERATION_FAILED"
    CONNECTIVITY_CHECK_FAILED = "CONNECTIVITY_CHECK_FAILED"
    REQUIRED_OBJECT_MISSING = "REQUIRED_OBJECT_MISSING"
    PROMISOR_CONFIGURATION_MISMATCH = "PROMISOR_CONFIGURATION_MISMATCH"
    CHECKPOINT_INTEGRITY_FAILURE = "CHECKPOINT_INTEGRITY_FAILURE"


@dataclass(frozen=True)
class LocalGitContract:
    """Frozen local-Git settings loaded from the methodological amendment."""

    methodology_sha256: str
    access_profile: str
    bare: bool
    shallow: bool
    single_branch: bool
    partial_filter: str
    fetch_exact_pinned_tip: bool
    completeness_checks: tuple[str, ...]


@dataclass(frozen=True)
class RepositoryAcquisitionRequest:
    """One canonical repository snapshot pinned before Git acquisition."""

    github_node_id: str
    canonical_repository: str
    default_branch: str
    pinned_default_tip_sha: str
    remote_url: str
    required_examined_object_oids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExaminedObject:
    oid: str
    object_type: str


@dataclass(frozen=True)
class RepositoryAcquisitionResult:
    """Machine-readable acquisition decision reconstructed from its manifest."""

    state: AcquisitionState
    failure_reason: AcquisitionFailure | None
    cache_key: str
    repository_path: Path
    pinned_ref: str
    resolved_tip: str | None
    ancestry_commit_count: int
    ancestry_sha256: str | None
    examined_objects: tuple[ExaminedObject, ...]
    checks: Mapping[str, bool]
    manifest_path: Path
    manifest_sha256: str
    resumed: bool


class GitCommandError(RuntimeError):
    """A credential-scrubbed Git command failure."""


@dataclass(frozen=True)
class GitOutput:
    stdout: str
    stderr: str


def _now() -> datetime:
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
            raise RuntimeError(f"immutable acquisition collision: {path}") from None
        return
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


class GitRunner:
    """Run Git without putting an authentication token in argv or persisted config."""

    def run(
        self,
        arguments: Sequence[str],
        *,
        repository: Path | None = None,
        token: str | None = None,
        input_text: str | None = None,
    ) -> GitOutput:
        command = ["git"]
        if repository is not None:
            command.extend(["-C", str(repository)])
        command.extend(arguments)
        environment = os.environ.copy()
        environment.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C",
            }
        )
        if token:
            # Environment-only command configuration avoids both argv exposure and
            # credential persistence in the bare repository's config.
            environment.update(
                {
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "http.extraHeader",
                    "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}",
                }
            )
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            env=environment,
            input=input_text,
            text=True,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.strip()
            if token:
                stderr = stderr.replace(token, "<redacted>")
            raise GitCommandError(f"git command failed ({arguments[0]}): {stderr}")
        return GitOutput(completed.stdout, completed.stderr)


def load_local_git_contract(methodology_path: Path) -> LocalGitContract:
    """Load and reject deviations from the frozen repository-snapshot contract."""

    raw = methodology_path.read_bytes()
    payload = yaml.safe_load(raw)
    if not isinstance(payload, dict):
        raise ValueError("methodology root must be a mapping")
    snapshot = payload.get("repository_snapshot")
    if not isinstance(snapshot, dict):
        raise ValueError("methodology lacks repository_snapshot")
    command = snapshot.get("clone_command_contract")
    checks = snapshot.get("completeness_checks")
    if not isinstance(command, dict) or not isinstance(checks, list):
        raise ValueError("repository_snapshot acquisition contract is malformed")
    if snapshot.get("git_access_profile") != "public_unauthenticated_only":
        raise ValueError("repository snapshot must use public unauthenticated Git transport")
    expected = {
        "bare": True,
        "shallow": False,
        "single_branch": True,
        "partial_filter": "blob:none",
        "fetch_exact_pinned_tip": True,
    }
    actual = {key: command.get(key) for key in expected}
    if actual != expected:
        raise ValueError(f"unsupported repository snapshot contract: {actual}")
    required_checks = {
        "pinned_tip_resolves",
        "is_shallow_repository_is_false",
        "complete_default_tip_ancestry_rev_list",
        "every_scientifically_examined_tree_and_blob_resolves",
        "git_fsck_connectivity_only_passes",
    }
    check_values = tuple(str(value) for value in checks)
    if set(check_values) != required_checks or len(check_values) != len(required_checks):
        raise ValueError("repository snapshot completeness checks differ from frozen contract")
    return LocalGitContract(
        methodology_sha256=hashlib.sha256(raw).hexdigest(),
        access_profile="public_unauthenticated_only",
        bare=True,
        shallow=False,
        single_branch=True,
        partial_filter="blob:none",
        fetch_exact_pinned_tip=True,
        completeness_checks=check_values,
    )


def request_from_snapshot(row: Mapping[str, Any]) -> RepositoryAcquisitionRequest:
    """Create a strict acquisition request from one repository_snapshot row."""

    required = (
        "github_node_id",
        "canonical_repository",
        "default_branch",
        "pinned_default_tip_sha",
    )
    missing = [key for key in required if not isinstance(row.get(key), str) or not row[key]]
    if missing:
        raise ValueError(f"repository snapshot lacks required acquisition fields: {missing}")
    canonical = str(row["canonical_repository"]).lower()
    return RepositoryAcquisitionRequest(
        github_node_id=str(row["github_node_id"]),
        canonical_repository=canonical,
        default_branch=str(row["default_branch"]),
        pinned_default_tip_sha=str(row["pinned_default_tip_sha"]),
        remote_url=f"https://github.com/{canonical}.git",
    )


def node_cache_key(github_node_id: str) -> str:
    """Return a filesystem-safe key derived solely from the stable GitHub node ID."""

    if not github_node_id:
        raise ValueError("github_node_id must not be empty")
    return hashlib.sha256(github_node_id.encode()).hexdigest()


def _validate_request(request: RepositoryAcquisitionRequest) -> None:
    if not request.github_node_id or "/" not in request.canonical_repository:
        raise ValueError("repository request lacks a GitHub node ID or canonical owner/name")
    if not request.default_branch:
        raise ValueError("default branch must not be empty")
    if not _SHA1.fullmatch(request.pinned_default_tip_sha):
        raise ValueError("pinned default tip must be a lowercase 40-character SHA-1")
    split = urlsplit(request.remote_url)
    if split.username is not None or split.password is not None:
        raise ValueError("remote URL must not contain credentials")
    for oid in request.required_examined_object_oids:
        if not _SHA1.fullmatch(oid):
            raise ValueError(f"invalid required examined object OID: {oid}")


def _paths(
    cache_root: Path, run_id: str, request: RepositoryAcquisitionRequest
) -> tuple[str, Path, str, Path, Path, Path]:
    if not _SAFE_RUN_ID.fullmatch(run_id):
        raise ValueError("run_id must contain only letters, digits, dot, underscore, or hyphen")
    key = node_cache_key(request.github_node_id)
    tip = request.pinned_default_tip_sha
    repository = cache_root / "repositories" / f"{key}.git"
    stem = f"{key}-{tip}"
    manifest = cache_root / "runs" / run_id / "manifests" / f"{stem}.json"
    checkpoint = cache_root / "runs" / run_id / "checkpoints" / f"{stem}.json"
    pinned_ref = f"refs/sbomtrail/pinned/{tip}"
    identity = cache_root / "identities" / f"{key}.json"
    return key, repository, pinned_ref, identity, manifest, checkpoint


def _load_resumed_result(
    cache_root: Path,
    manifest_path: Path,
    checkpoint_path: Path,
    *,
    request: RepositoryAcquisitionRequest,
    run_id: str,
    contract: LocalGitContract,
    source_snapshot_sha256: str,
    code_commit: str,
) -> RepositoryAcquisitionResult | None:
    if not manifest_path.exists() and not checkpoint_path.exists():
        return None
    if not manifest_path.is_file():
        raise RuntimeError("checkpoint exists without its immutable acquisition manifest")
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    expected = {
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_commit": code_commit,
        "github_node_id": request.github_node_id,
        "pinned_default_tip_sha": request.pinned_default_tip_sha,
    }
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise RuntimeError("acquisition manifest does not match the requested frozen inputs")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    checkpoint_payload = {
        "schema_version": 1,
        **expected,
        "manifest_path": str(manifest_path.relative_to(cache_root)),
        "manifest_sha256": manifest_sha,
        "state": manifest["state"],
    }
    _write_immutable(checkpoint_path, _canonical_json(checkpoint_payload))
    return _result_from_manifest(cache_root, manifest_path, manifest, manifest_sha, resumed=True)


def _result_from_manifest(
    cache_root: Path,
    manifest_path: Path,
    manifest: Mapping[str, Any],
    manifest_sha: str,
    *,
    resumed: bool,
) -> RepositoryAcquisitionResult:
    failure_value = manifest.get("failure_reason")
    return RepositoryAcquisitionResult(
        state=AcquisitionState(str(manifest["state"])),
        failure_reason=AcquisitionFailure(str(failure_value)) if failure_value else None,
        cache_key=str(manifest["cache_key"]),
        repository_path=cache_root / str(manifest["repository_path"]),
        pinned_ref=str(manifest["pinned_ref"]),
        resolved_tip=str(manifest["resolved_tip"]) if manifest.get("resolved_tip") else None,
        ancestry_commit_count=int(manifest["ancestry_commit_count"]),
        ancestry_sha256=(
            str(manifest["ancestry_sha256"]) if manifest.get("ancestry_sha256") else None
        ),
        examined_objects=tuple(
            ExaminedObject(str(item["oid"]), str(item["object_type"]))
            for item in manifest.get("examined_objects", [])
        ),
        checks={str(key): bool(value) for key, value in manifest["checks"].items()},
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        resumed=resumed,
    )


def _ensure_identity(identity_path: Path, request: RepositoryAcquisitionRequest) -> None:
    payload = {
        "schema_version": 1,
        "cache_key_basis": "github_node_id",
        "github_node_id": request.github_node_id,
        "cache_key": node_cache_key(request.github_node_id),
    }
    _write_immutable(identity_path, _canonical_json(payload))


def _initialize_repository(
    runner: GitRunner,
    repository: Path,
    request: RepositoryAcquisitionRequest,
) -> None:
    if not repository.exists():
        repository.parent.mkdir(parents=True, exist_ok=True)
        runner.run(["init", "--bare", str(repository)])
    bare = runner.run(["rev-parse", "--is-bare-repository"], repository=repository)
    if bare.stdout.strip() != "true":
        raise GitCommandError("node cache path is not a bare Git repository")
    try:
        runner.run(["remote", "get-url", "origin"], repository=repository)
        runner.run(["remote", "set-url", "origin", request.remote_url], repository=repository)
    except GitCommandError:
        runner.run(["remote", "add", "origin", request.remote_url], repository=repository)
    runner.run(["config", "remote.origin.promisor", "true"], repository=repository)
    runner.run(
        ["config", "remote.origin.partialclonefilter", "blob:none"], repository=repository
    )


def _fetch_exact_tip(
    runner: GitRunner,
    repository: Path,
    request: RepositoryAcquisitionRequest,
    pinned_ref: str,
    token: str | None,
) -> None:
    try:
        existing = runner.run(
            ["rev-parse", "--verify", f"{pinned_ref}^{{commit}}"], repository=repository
        ).stdout.strip()
    except GitCommandError:
        existing = ""
    if existing:
        if existing != request.pinned_default_tip_sha:
            raise GitCommandError("immutable pinned ref resolves to a different commit")
        return
    runner.run(
        [
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--filter=blob:none",
            "origin",
            f"+{request.pinned_default_tip_sha}:{pinned_ref}",
        ],
        repository=repository,
        token=token,
    )


def _verify_repository(
    runner: GitRunner,
    repository: Path,
    request: RepositoryAcquisitionRequest,
    pinned_ref: str,
    token: str | None,
    checks: dict[str, bool],
) -> tuple[str, str, tuple[str, ...], tuple[ExaminedObject, ...], dict[str, bool]]:
    resolved = runner.run(
        ["rev-parse", "--verify", f"{pinned_ref}^{{commit}}"], repository=repository
    ).stdout.strip()
    checks["pinned_tip_resolves"] = True
    if resolved != request.pinned_default_tip_sha:
        raise GitCommandError("pinned ref does not resolve to the requested tip")

    shallow = runner.run(
        ["rev-parse", "--is-shallow-repository"], repository=repository
    ).stdout.strip()
    if shallow != "false":
        raise GitCommandError("repository reports a shallow history")
    checks["is_shallow_repository_is_false"] = True

    try:
        ancestry_output = runner.run(
            ["rev-list", "--topo-order", "--parents", pinned_ref], repository=repository
        ).stdout
    except GitCommandError as error:
        raise GitCommandError(f"ancestry enumeration failed: {error}") from error
    ancestry_lines = tuple(line for line in ancestry_output.splitlines() if line)
    if not ancestry_lines or ancestry_lines[0].split()[0] != resolved:
        raise GitCommandError("full ancestry enumeration returned an invalid root record")
    for line in ancestry_lines:
        if not all(_SHA1.fullmatch(value) for value in line.split()):
            raise GitCommandError("full ancestry enumeration returned a malformed OID")
    checks["complete_default_tip_ancestry_rev_list"] = True

    try:
        runner.run(
            ["fsck", "--connectivity-only", "--no-dangling", pinned_ref],
            repository=repository,
        )
    except GitCommandError as error:
        raise GitCommandError(f"fsck connectivity check failed: {error}") from error
    checks["git_fsck_connectivity_only_passes"] = True

    examined: dict[str, ExaminedObject] = {}
    try:
        commit_tree_output = runner.run(
            ["log", "--topo-order", "--format=%H %T", pinned_ref],
            repository=repository,
        ).stdout
        commit_tree_pairs = tuple(
            tuple(line.split()) for line in commit_tree_output.splitlines() if line
        )
        malformed_pair = any(
            len(pair) != 2 or not all(_SHA1.fullmatch(oid) for oid in pair)
            for pair in commit_tree_pairs
        )
        if malformed_pair:
            raise GitCommandError("commit/tree enumeration returned a malformed OID")
        ancestry_commits = {line.split()[0] for line in ancestry_lines}
        if {pair[0] for pair in commit_tree_pairs} != ancestry_commits:
            raise GitCommandError("commit/tree enumeration differs from complete ancestry")
        expected_types: dict[str, str | None] = {}
        for commit_oid, tree_oid in commit_tree_pairs:
            expected_types[commit_oid] = "commit"
            expected_types[tree_oid] = "tree"
        for oid in request.required_examined_object_oids:
            expected_types.setdefault(oid, None)
        ordered_oids = tuple(sorted(expected_types))
        batch = runner.run(
            ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
            repository=repository,
            token=token,
            input_text="\n".join(ordered_oids) + "\n",
        ).stdout.splitlines()
        if len(batch) != len(ordered_oids):
            raise GitCommandError("batch object resolution returned an incomplete result")
        for requested_oid, line in zip(ordered_oids, batch, strict=True):
            parts = line.split()
            if len(parts) != 2 or parts[0] != requested_oid or parts[1] == "missing":
                raise GitCommandError(f"required object is missing: {requested_oid}")
            expected_type = expected_types[requested_oid]
            if expected_type is not None and parts[1] != expected_type:
                raise GitCommandError(
                    f"required object type mismatch: {requested_oid}/{parts[1]}"
                )
            examined[requested_oid] = ExaminedObject(requested_oid, parts[1])
    except GitCommandError as error:
        raise GitCommandError(f"required object resolution failed: {error}") from error
    checks["every_scientifically_examined_tree_and_blob_resolves"] = True

    try:
        promisor = runner.run(
            ["config", "--get", "remote.origin.promisor"], repository=repository
        ).stdout.strip()
        partial_filter = runner.run(
            ["config", "--get", "remote.origin.partialclonefilter"], repository=repository
        ).stdout.strip()
    except GitCommandError as error:
        raise GitCommandError(f"promisor configuration check failed: {error}") from error
    if promisor != "true" or partial_filter != "blob:none":
        raise GitCommandError("repository does not retain the frozen promisor configuration")
    ancestry_bytes = ("\n".join(ancestry_lines) + "\n").encode()
    return (
        resolved,
        hashlib.sha256(ancestry_bytes).hexdigest(),
        ancestry_lines,
        tuple(examined[key] for key in sorted(examined)),
        checks,
    )


def acquire_repository(
    request: RepositoryAcquisitionRequest,
    *,
    cache_root: Path,
    run_id: str,
    contract: LocalGitContract,
    source_snapshot_sha256: str,
    code_commit: str,
    token: str | None = None,
    runner: GitRunner | None = None,
    now: Callable[[], datetime] = _now,
) -> RepositoryAcquisitionResult:
    """Acquire and verify one pinned history, or record an indeterminate state."""

    _validate_request(request)
    if not _SHA1.fullmatch(code_commit):
        raise ValueError("code_commit must be a lowercase 40-character Git SHA-1")
    runner = runner or GitRunner()
    key, repository, pinned_ref, identity, manifest_path, checkpoint_path = _paths(
        cache_root, run_id, request
    )
    resumed = _load_resumed_result(
        cache_root,
        manifest_path,
        checkpoint_path,
        request=request,
        run_id=run_id,
        contract=contract,
        source_snapshot_sha256=source_snapshot_sha256,
        code_commit=code_commit,
    )
    if resumed is not None:
        return resumed

    started_at = now().astimezone(UTC)
    state = AcquisitionState.INDETERMINATE
    failure: AcquisitionFailure | None = None
    failure_detail: str | None = None
    resolved_tip: str | None = None
    ancestry_sha: str | None = None
    ancestry_lines: tuple[str, ...] = ()
    examined: tuple[ExaminedObject, ...] = ()
    checks = {check: False for check in contract.completeness_checks}
    try:
        _ensure_identity(identity, request)
    except RuntimeError as error:
        failure = AcquisitionFailure.CACHE_IDENTITY_COLLISION
        failure_detail = str(error)
    if failure is None:
        try:
            _initialize_repository(runner, repository, request)
        except GitCommandError as error:
            failure = AcquisitionFailure.REPOSITORY_INITIALIZATION_FAILED
            failure_detail = str(error)
    if failure is None:
        try:
            _fetch_exact_tip(runner, repository, request, pinned_ref, token)
        except GitCommandError as error:
            failure_detail = str(error)
            failure = (
                AcquisitionFailure.PINNED_TIP_MISMATCH
                if "different commit" in failure_detail
                else AcquisitionFailure.FETCH_FAILED
            )
    if failure is None:
        try:
            resolved_tip, ancestry_sha, ancestry_lines, examined, checks = _verify_repository(
                runner, repository, request, pinned_ref, token, checks
            )
            state = AcquisitionState.COMPLETE
        except GitCommandError as error:
            failure_detail = str(error)
            if "different commit" in failure_detail or "requested tip" in failure_detail:
                failure = AcquisitionFailure.PINNED_TIP_MISMATCH
            elif "shallow" in failure_detail:
                failure = AcquisitionFailure.SHALLOW_REPOSITORY
            elif "ancestry" in failure_detail:
                failure = AcquisitionFailure.ANCESTRY_ENUMERATION_FAILED
            elif "fsck" in failure_detail:
                failure = AcquisitionFailure.CONNECTIVITY_CHECK_FAILED
            elif "required object" in failure_detail:
                failure = AcquisitionFailure.REQUIRED_OBJECT_MISSING
            elif "promisor" in failure_detail:
                failure = AcquisitionFailure.PROMISOR_CONFIGURATION_MISMATCH
            else:
                failure = AcquisitionFailure.PINNED_TIP_DOES_NOT_RESOLVE

    completed_at = now().astimezone(UTC)
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_commit": code_commit,
        "github_node_id": request.github_node_id,
        "canonical_repository": request.canonical_repository,
        "default_branch": request.default_branch,
        "remote_url": request.remote_url,
        "pinned_default_tip_sha": request.pinned_default_tip_sha,
        "pinned_ref": pinned_ref,
        "cache_key": key,
        "cache_key_basis": "github_node_id",
        "repository_path": str(repository.relative_to(cache_root)),
        "clone_contract": {
            "access_profile": contract.access_profile,
            "bare": contract.bare,
            "shallow": contract.shallow,
            "single_branch": contract.single_branch,
            "partial_filter": contract.partial_filter,
            "fetch_exact_pinned_tip": contract.fetch_exact_pinned_tip,
            "tags": False,
            "submodules": False,
        },
        "state": state.value,
        "failure_reason": failure.value if failure else None,
        "failure_detail": failure_detail,
        "resolved_tip": resolved_tip,
        "ancestry_commit_count": len(ancestry_lines),
        "ancestry_sha256": ancestry_sha,
        "examined_objects": [asdict(item) for item in examined],
        "checks": dict(checks),
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
        "credential_persistence": False,
    }
    manifest_bytes = _canonical_json(manifest)
    if token and token.encode() in manifest_bytes:
        raise RuntimeError("credential persistence guard rejected acquisition manifest")
    _write_immutable(manifest_path, manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    checkpoint = {
        "schema_version": 1,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_commit": code_commit,
        "github_node_id": request.github_node_id,
        "pinned_default_tip_sha": request.pinned_default_tip_sha,
        "manifest_path": str(manifest_path.relative_to(cache_root)),
        "manifest_sha256": manifest_sha,
        "state": state.value,
    }
    checkpoint_bytes = _canonical_json(checkpoint)
    if token and token.encode() in checkpoint_bytes:
        raise RuntimeError("credential persistence guard rejected acquisition checkpoint")
    _write_immutable(checkpoint_path, checkpoint_bytes)
    return _result_from_manifest(
        cache_root, manifest_path, manifest, manifest_sha, resumed=False
    )


def write_acquisition_run_summary(
    path: Path,
    *,
    cache_root: Path,
    run_id: str,
    contract: LocalGitContract,
    source_snapshot_path: Path,
    code_commit: str,
    results: Sequence[RepositoryAcquisitionResult],
) -> str:
    """Write an immutable, credential-free run summary and return its SHA-256."""

    states: dict[str, int] = {}
    failures: dict[str, int] = {}
    for result in results:
        states[result.state.value] = states.get(result.state.value, 0) + 1
        if result.failure_reason:
            failures[result.failure_reason.value] = failures.get(result.failure_reason.value, 0) + 1
    payload = {
        "schema_version": 1,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_path": str(source_snapshot_path),
        "source_snapshot_sha256": sha256_file(source_snapshot_path),
        "code_commit": code_commit,
        "repository_count": len(results),
        "state_counts": dict(sorted(states.items())),
        "failure_counts": dict(sorted(failures.items())),
        "manifests": [
            {
                "cache_key": result.cache_key,
                "pinned_ref": result.pinned_ref,
                "manifest_path": str(result.manifest_path.relative_to(cache_root)),
                "manifest_sha256": result.manifest_sha256,
            }
            for result in sorted(results, key=lambda item: (item.cache_key, item.pinned_ref))
        ],
    }
    content = _canonical_json(payload)
    _write_immutable(path, content)
    return hashlib.sha256(content).hexdigest()
