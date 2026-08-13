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
import stat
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
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ACQUISITION_PROVENANCE_SCHEMA_VERSION = 3
LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION = 2
PRIVATE_RESEARCH_WORKSPACE_ROLE = "private_research_workspace"
PUBLIC_MIRROR_REPOSITORY_ROLE = "publication_reproduction_mirror"
EXECUTING_REPOSITORY_ROLES = frozenset(
    {PRIVATE_RESEARCH_WORKSPACE_ROLE, PUBLIC_MIRROR_REPOSITORY_ROLE}
)
ACQUISITION_SOURCE_BUNDLE_PATHS = (
    "configs/revision_v1/methodology.yaml",
    "scripts/22_revision_git_acquisition.py",
    "src/sbomtrail/revision/repository_acquisition.py",
)
PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS = (
    *ACQUISITION_SOURCE_BUNDLE_PATHS,
    "scripts/25_revision_git_acquisition_evidence.py",
    "src/sbomtrail/revision/acquisition_evidence.py",
)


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


class CodeProvenanceFailure(StrEnum):
    """Stable fail-closed reasons for an unverifiable executed source bundle."""

    INVALID_COMMIT = "INVALID_COMMIT"
    COMMIT_NOT_FOUND = "COMMIT_NOT_FOUND"
    INVALID_SOURCE_PATH = "INVALID_SOURCE_PATH"
    SOURCE_PATH_SYMLINK = "SOURCE_PATH_SYMLINK"
    SOURCE_PATH_NOT_REGULAR = "SOURCE_PATH_NOT_REGULAR"
    SOURCE_TREE_DIRTY = "SOURCE_TREE_DIRTY"
    SOURCE_COMMIT_MISMATCH = "SOURCE_COMMIT_MISMATCH"
    SOURCE_HASH_MISMATCH = "SOURCE_HASH_MISMATCH"


class CodeProvenanceError(RuntimeError):
    """The scientific code/config bundle cannot be bound to a clean commit."""

    def __init__(self, reason: CodeProvenanceFailure, detail: str) -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason


class EvidencePathError(RuntimeError):
    """An evidence path is outside its root, a symlink, or the wrong file type."""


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
class SourceFileHash:
    path: str
    sha256: str


@dataclass(frozen=True)
class CodeProvenance:
    """Exact clean source/config bundle executed by one repository role."""

    schema_version: int
    executing_repository_role: str
    executing_commit: str
    executed_source_files: tuple[SourceFileHash, ...]
    executed_source_bundle_sha256: str
    private_origin_commit: str | None
    public_mirror_commit: str | None

    def payload(self) -> dict[str, object]:
        if self.schema_version == LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION:
            return {
                "generator_repository_role": PRIVATE_RESEARCH_WORKSPACE_ROLE,
                "generator_code_commit": self.executing_commit,
                "generator_source_files_sha256": {
                    item.path: item.sha256 for item in self.executed_source_files
                },
                "generator_source_bundle_sha256": self.executed_source_bundle_sha256,
                "public_mirror_repository_role": PUBLIC_MIRROR_REPOSITORY_ROLE,
                "public_mirror_revision": None,
                "public_mirror_revision_status": "NOT_YET_MATERIALIZED",
            }
        return {
            "schema_version": self.schema_version,
            "executing_repository_role": self.executing_repository_role,
            "executing_commit": self.executing_commit,
            "executed_source_files_sha256": {
                item.path: item.sha256 for item in self.executed_source_files
            },
            "executed_source_bundle_sha256": self.executed_source_bundle_sha256,
            "private_origin_commit": self.private_origin_commit,
            "private_origin_commit_status": (
                "EXTERNAL_METADATA_NOT_LOCALLY_VERIFIED"
                if self.private_origin_commit is not None
                and self.executing_repository_role == PUBLIC_MIRROR_REPOSITORY_ROLE
                else "LOCAL_EXECUTING_COMMIT"
                if self.private_origin_commit is not None
                else "NOT_RECORDED"
            ),
            "public_mirror_commit": self.public_mirror_commit,
        }

    # Compatibility aliases keep outcome-free population measurement readable
    # while its persisted schema migrates separately from this provenance fix.
    @property
    def generator_repository_role(self) -> str:
        return self.executing_repository_role

    @property
    def generator_code_commit(self) -> str:
        return self.executing_commit

    @property
    def generator_source_files(self) -> tuple[SourceFileHash, ...]:
        return self.executed_source_files

    @property
    def generator_source_bundle_sha256(self) -> str:
        return self.executed_source_bundle_sha256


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


def validate_run_id(run_id: str) -> str:
    """Validate the one path-safe run identifier accepted at every interface."""

    if not _SAFE_RUN_ID.fullmatch(run_id):
        raise ValueError("run_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    return run_id


def validate_git_sha1(value: str, *, field: str) -> str:
    """Require a full lowercase 40-hex Git object identifier."""

    if not _SHA1.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase 40-character Git SHA-1")
    return value


def validate_sha256(value: str, *, field: str) -> str:
    """Require one canonical lowercase SHA-256 digest."""

    if not _SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase 64-character SHA-256")
    return value


def _absolute_lexical(path: Path) -> Path:
    return Path(os.path.abspath(path))


def contained_evidence_path(
    root: Path,
    candidate: Path,
    *,
    expected: str,
    allow_missing: bool = False,
) -> Path:
    """Resolve a contained path while rejecting every in-root symlink component."""

    if expected not in {"file", "directory", "any"}:
        raise ValueError(f"unsupported expected path type: {expected}")
    root_absolute = _absolute_lexical(root)
    candidate_absolute = _absolute_lexical(candidate)
    try:
        relative = candidate_absolute.relative_to(root_absolute)
    except ValueError as error:
        raise EvidencePathError(f"evidence path escapes root: {candidate}") from error
    if root_absolute.is_symlink():
        raise EvidencePathError(f"evidence root is a symlink: {root_absolute}")
    current = root_absolute
    for component in relative.parts:
        current = current / component
        if current.is_symlink():
            raise EvidencePathError(f"evidence path contains a symlink: {current}")
    root_resolved = root_absolute.resolve(strict=False)
    candidate_resolved = candidate_absolute.resolve(strict=False)
    if not candidate_resolved.is_relative_to(root_resolved):
        raise EvidencePathError(f"resolved evidence path escapes root: {candidate}")
    if not candidate_absolute.exists():
        if allow_missing:
            return candidate_absolute
        raise EvidencePathError(f"evidence path does not exist: {candidate_absolute}")
    mode = candidate_absolute.stat(follow_symlinks=False).st_mode
    if expected == "file" and not stat.S_ISREG(mode):
        raise EvidencePathError(f"evidence path is not a regular file: {candidate_absolute}")
    if expected == "directory" and not stat.S_ISDIR(mode):
        raise EvidencePathError(f"evidence path is not a directory: {candidate_absolute}")
    return candidate_absolute


def _source_bundle_sha(files: Sequence[SourceFileHash]) -> str:
    payload = {item.path: item.sha256 for item in sorted(files, key=lambda item: item.path)}
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def capture_code_provenance(
    repository_root: Path,
    relative_paths: Sequence[str],
    *,
    executing_repository_role: str,
    private_origin_commit: str | None = None,
    code_commit: str | None = None,
    runner: GitRunner | None = None,
) -> CodeProvenance:
    """Bind an executed allowlisted bundle to its actual clean repository commit."""

    if executing_repository_role not in EXECUTING_REPOSITORY_ROLES:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH,
            f"unsupported executing repository role: {executing_repository_role}",
        )
    runner = runner or GitRunner()
    root = contained_evidence_path(repository_root, repository_root, expected="directory")
    if code_commit is None:
        try:
            code_commit = runner.run(["rev-parse", "HEAD"], repository=root).stdout.strip()
        except GitCommandError as error:
            raise CodeProvenanceError(CodeProvenanceFailure.COMMIT_NOT_FOUND, str(error)) from error
    try:
        validate_git_sha1(code_commit, field="code_commit")
    except ValueError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.INVALID_COMMIT, str(error)) from error
    try:
        runner.run(["cat-file", "-e", f"{code_commit}^{{commit}}"], repository=root)
    except GitCommandError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.COMMIT_NOT_FOUND, str(error)) from error

    normalized_paths = tuple(sorted(dict.fromkeys(relative_paths)))
    if not normalized_paths:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH, "source bundle is empty"
        )
    source_hashes: list[SourceFileHash] = []
    for value in normalized_paths:
        relative = Path(value)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != value:
            raise CodeProvenanceError(CodeProvenanceFailure.INVALID_SOURCE_PATH, value)
        try:
            source_path = contained_evidence_path(root, root / relative, expected="file")
        except EvidencePathError as error:
            reason = (
                CodeProvenanceFailure.SOURCE_PATH_SYMLINK
                if "symlink" in str(error)
                else CodeProvenanceFailure.SOURCE_PATH_NOT_REGULAR
            )
            raise CodeProvenanceError(reason, str(error)) from error
        source_hashes.append(SourceFileHash(value, sha256_file(source_path)))

    try:
        status = runner.run(
            ["status", "--porcelain=v1", "--untracked-files=all", "--", *normalized_paths],
            repository=root,
        ).stdout
    except GitCommandError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.SOURCE_TREE_DIRTY, str(error)) from error
    if status.strip():
        raise CodeProvenanceError(CodeProvenanceFailure.SOURCE_TREE_DIRTY, status.strip())
    try:
        runner.run(["diff", "--quiet", code_commit, "--", *normalized_paths], repository=root)
    except GitCommandError as error:
        raise CodeProvenanceError(
            CodeProvenanceFailure.SOURCE_COMMIT_MISMATCH, str(error)
        ) from error

    for item in source_hashes:
        try:
            committed = runner.run(
                ["show", f"{code_commit}:{item.path}"], repository=root
            ).stdout.encode()
        except GitCommandError as error:
            raise CodeProvenanceError(
                CodeProvenanceFailure.SOURCE_COMMIT_MISMATCH, str(error)
            ) from error
        if hashlib.sha256(committed).hexdigest() != item.sha256:
            raise CodeProvenanceError(CodeProvenanceFailure.SOURCE_HASH_MISMATCH, item.path)
    ordered = tuple(sorted(source_hashes, key=lambda item: item.path))
    if private_origin_commit is not None:
        try:
            validate_git_sha1(private_origin_commit, field="private_origin_commit")
        except ValueError as error:
            raise CodeProvenanceError(CodeProvenanceFailure.INVALID_COMMIT, str(error)) from error
    if executing_repository_role == PRIVATE_RESEARCH_WORKSPACE_ROLE:
        if private_origin_commit not in {None, code_commit}:
            raise CodeProvenanceError(
                CodeProvenanceFailure.INVALID_COMMIT,
                "private execution origin must equal its executing commit",
            )
        private_origin_commit = code_commit
        public_mirror_commit = None
    else:
        public_mirror_commit = code_commit
    return CodeProvenance(
        schema_version=ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        executing_repository_role=executing_repository_role,
        executing_commit=code_commit,
        executed_source_files=ordered,
        executed_source_bundle_sha256=_source_bundle_sha(ordered),
        private_origin_commit=private_origin_commit,
        public_mirror_commit=public_mirror_commit,
    )


def code_provenance_from_payload(value: object) -> CodeProvenance:
    """Parse truthful v3 provenance or a legacy private-workspace v2 record."""

    if not isinstance(value, dict):
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH, "code_provenance is absent"
        )
    is_legacy = "executing_repository_role" not in value
    files_key = "generator_source_files_sha256" if is_legacy else "executed_source_files_sha256"
    bundle_key = "generator_source_bundle_sha256" if is_legacy else "executed_source_bundle_sha256"
    files = value.get(files_key)
    if not isinstance(files, dict) or not files:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH, "source file hashes are absent"
        )
    items: list[SourceFileHash] = []
    for path, digest in sorted(files.items()):
        if not isinstance(path, str) or not isinstance(digest, str):
            raise CodeProvenanceError(
                CodeProvenanceFailure.SOURCE_HASH_MISMATCH, "malformed source hash map"
            )
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != path:
            raise CodeProvenanceError(CodeProvenanceFailure.INVALID_SOURCE_PATH, path)
        try:
            validate_sha256(digest, field=f"source hash for {path}")
        except ValueError as error:
            raise CodeProvenanceError(
                CodeProvenanceFailure.SOURCE_HASH_MISMATCH, str(error)
            ) from error
        items.append(SourceFileHash(path, digest))
    private_origin_commit: str | None
    public_mirror_commit: str | None
    if is_legacy:
        legacy_fields_valid = (
            value.get("generator_repository_role") == PRIVATE_RESEARCH_WORKSPACE_ROLE
            and value.get("public_mirror_repository_role") == PUBLIC_MIRROR_REPOSITORY_ROLE
            and value.get("public_mirror_revision") is None
            and value.get("public_mirror_revision_status") == "NOT_YET_MATERIALIZED"
        )
        if not legacy_fields_valid:
            raise CodeProvenanceError(
                CodeProvenanceFailure.INVALID_SOURCE_PATH,
                "legacy provenance role or mirror fields are invalid",
            )
        executing_role = PRIVATE_RESEARCH_WORKSPACE_ROLE
        executing_commit = str(value.get("generator_code_commit"))
        private_origin_commit = executing_commit
        public_mirror_commit = None
        schema_version = LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION
    else:
        if value.get("schema_version") != ACQUISITION_PROVENANCE_SCHEMA_VERSION:
            raise CodeProvenanceError(
                CodeProvenanceFailure.INVALID_SOURCE_PATH,
                "unsupported code provenance schema",
            )
        executing_role = str(value.get("executing_repository_role"))
        executing_commit = str(value.get("executing_commit"))
        private_origin_commit = (
            str(value["private_origin_commit"])
            if value.get("private_origin_commit") is not None
            else None
        )
        public_mirror_commit = (
            str(value["public_mirror_commit"])
            if value.get("public_mirror_commit") is not None
            else None
        )
        schema_version = ACQUISITION_PROVENANCE_SCHEMA_VERSION
    provenance = CodeProvenance(
        schema_version=schema_version,
        executing_repository_role=executing_role,
        executing_commit=executing_commit,
        executed_source_files=tuple(items),
        executed_source_bundle_sha256=str(value.get(bundle_key)),
        private_origin_commit=private_origin_commit,
        public_mirror_commit=public_mirror_commit,
    )
    try:
        validate_git_sha1(provenance.executing_commit, field="executing_commit")
    except ValueError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.INVALID_COMMIT, str(error)) from error
    try:
        validate_sha256(
            provenance.executed_source_bundle_sha256,
            field="executed_source_bundle_sha256",
        )
    except ValueError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.SOURCE_HASH_MISMATCH, str(error)) from error
    if provenance.executing_repository_role not in EXECUTING_REPOSITORY_ROLES:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH, "executing repository role mismatch"
        )
    for field, commit in (
        ("private_origin_commit", provenance.private_origin_commit),
        ("public_mirror_commit", provenance.public_mirror_commit),
    ):
        if commit is not None:
            try:
                validate_git_sha1(commit, field=field)
            except ValueError as error:
                raise CodeProvenanceError(
                    CodeProvenanceFailure.INVALID_COMMIT, str(error)
                ) from error
    if provenance.executing_repository_role == PRIVATE_RESEARCH_WORKSPACE_ROLE:
        if (
            provenance.private_origin_commit != provenance.executing_commit
            or provenance.public_mirror_commit is not None
        ):
            raise CodeProvenanceError(
                CodeProvenanceFailure.INVALID_SOURCE_PATH,
                "private execution provenance has inconsistent origin or mirror commits",
            )
    elif provenance.public_mirror_commit != provenance.executing_commit:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH,
            "public execution must identify its executing commit as the public mirror commit",
        )
    if _source_bundle_sha(provenance.executed_source_files) != (
        provenance.executed_source_bundle_sha256
    ):
        raise CodeProvenanceError(
            CodeProvenanceFailure.SOURCE_HASH_MISMATCH, "source bundle hash mismatch"
        )
    return provenance


def verify_recorded_code_provenance(
    repository_root: Path,
    provenance: CodeProvenance,
    *,
    expected_paths: Sequence[str],
    runner: GitRunner | None = None,
) -> None:
    """Verify recorded file hashes against their executing commit, not current files."""

    provenance = code_provenance_from_payload(provenance.payload())
    runner = runner or GitRunner()
    root = contained_evidence_path(repository_root, repository_root, expected="directory")
    expected = tuple(sorted(dict.fromkeys(expected_paths)))
    if tuple(item.path for item in provenance.executed_source_files) != expected:
        raise CodeProvenanceError(
            CodeProvenanceFailure.INVALID_SOURCE_PATH, "recorded source bundle path set mismatch"
        )
    try:
        runner.run(
            ["cat-file", "-e", f"{provenance.executing_commit}^{{commit}}"],
            repository=root,
        )
    except GitCommandError as error:
        raise CodeProvenanceError(CodeProvenanceFailure.COMMIT_NOT_FOUND, str(error)) from error
    for item in provenance.executed_source_files:
        try:
            committed = runner.run(
                ["show", f"{provenance.executing_commit}:{item.path}"], repository=root
            ).stdout.encode()
        except GitCommandError as error:
            raise CodeProvenanceError(
                CodeProvenanceFailure.SOURCE_COMMIT_MISMATCH, str(error)
            ) from error
        if hashlib.sha256(committed).hexdigest() != item.sha256:
            raise CodeProvenanceError(CodeProvenanceFailure.SOURCE_HASH_MISMATCH, item.path)


def _write_immutable(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise EvidencePathError(f"immutable target is a symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o644)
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
    tip = validate_git_sha1(str(row["pinned_default_tip_sha"]), field="pinned default tip")
    return RepositoryAcquisitionRequest(
        github_node_id=str(row["github_node_id"]),
        canonical_repository=canonical,
        default_branch=str(row["default_branch"]),
        pinned_default_tip_sha=tip,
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
    validate_git_sha1(request.pinned_default_tip_sha, field="pinned default tip")
    split = urlsplit(request.remote_url)
    if split.username is not None or split.password is not None:
        raise ValueError("remote URL must not contain credentials")
    for oid in request.required_examined_object_oids:
        if not _SHA1.fullmatch(oid):
            raise ValueError(f"invalid required examined object OID: {oid}")


def _paths(
    cache_root: Path, run_id: str, request: RepositoryAcquisitionRequest
) -> tuple[str, Path, str, Path, Path, Path]:
    validate_run_id(run_id)
    validate_git_sha1(request.pinned_default_tip_sha, field="pinned default tip")
    if cache_root.is_symlink():
        raise EvidencePathError(f"cache root is a symlink: {cache_root}")
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_root = contained_evidence_path(cache_root, cache_root, expected="directory")
    key = node_cache_key(request.github_node_id)
    tip = request.pinned_default_tip_sha
    repository = cache_root / "repositories" / f"{key}.git"
    stem = f"{key}-{tip}"
    manifest = cache_root / "runs" / run_id / "manifests" / f"{stem}.json"
    checkpoint = cache_root / "runs" / run_id / "checkpoints" / f"{stem}.json"
    pinned_ref = f"refs/sbomtrail/pinned/{tip}"
    identity = cache_root / "identities" / f"{key}.json"
    for candidate, expected in (
        (repository, "directory"),
        (manifest, "file"),
        (checkpoint, "file"),
        (identity, "file"),
    ):
        contained_evidence_path(cache_root, candidate, expected=expected, allow_missing=True)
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
    code_provenance: CodeProvenance,
) -> RepositoryAcquisitionResult | None:
    if not manifest_path.exists() and not checkpoint_path.exists():
        return None
    if not manifest_path.is_file():
        raise RuntimeError("checkpoint exists without its immutable acquisition manifest")
    contained_evidence_path(cache_root, manifest_path, expected="file")
    if checkpoint_path.exists():
        contained_evidence_path(cache_root, checkpoint_path, expected="file")
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    expected = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_provenance": code_provenance.payload(),
        "github_node_id": request.github_node_id,
        "pinned_default_tip_sha": request.pinned_default_tip_sha,
    }
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise RuntimeError("acquisition manifest does not match the requested frozen inputs")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    checkpoint_payload = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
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
    repository_relative = Path(str(manifest["repository_path"]))
    if repository_relative.is_absolute() or ".." in repository_relative.parts:
        raise EvidencePathError("manifest repository path is not safe and relative")
    repository = contained_evidence_path(
        cache_root, cache_root / repository_relative, expected="directory"
    )
    return RepositoryAcquisitionResult(
        state=AcquisitionState(str(manifest["state"])),
        failure_reason=AcquisitionFailure(str(failure_value)) if failure_value else None,
        cache_key=str(manifest["cache_key"]),
        repository_path=repository,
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
    if repository.is_symlink():
        raise GitCommandError("node cache repository path is a symlink")
    if not repository.exists():
        repository.parent.mkdir(parents=True, exist_ok=True)
        runner.run(["init", "--bare", str(repository)])
    if repository.is_symlink() or not repository.is_dir():
        raise GitCommandError("node cache path is not a real directory")
    bare = runner.run(["rev-parse", "--is-bare-repository"], repository=repository)
    if bare.stdout.strip() != "true":
        raise GitCommandError("node cache path is not a bare Git repository")
    try:
        runner.run(["remote", "get-url", "origin"], repository=repository)
        runner.run(["remote", "set-url", "origin", request.remote_url], repository=repository)
    except GitCommandError:
        runner.run(["remote", "add", "origin", request.remote_url], repository=repository)
    runner.run(["config", "remote.origin.promisor", "true"], repository=repository)
    runner.run(["config", "remote.origin.partialclonefilter", "blob:none"], repository=repository)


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
                raise GitCommandError(f"required object type mismatch: {requested_oid}/{parts[1]}")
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
    code_provenance: CodeProvenance,
    token: str | None = None,
    runner: GitRunner | None = None,
    now: Callable[[], datetime] = _now,
) -> RepositoryAcquisitionResult:
    """Acquire and verify one pinned history, or record an indeterminate state."""

    _validate_request(request)
    validate_run_id(run_id)
    validate_sha256(source_snapshot_sha256, field="source_snapshot_sha256")
    code_provenance_from_payload(code_provenance.payload())
    runner = runner or GitRunner()
    key, repository, pinned_ref, identity, manifest_path, checkpoint_path = _paths(
        cache_root, run_id, request
    )
    # `_paths` canonicalizes a possibly relative CLI cache root. Keep every
    # subsequent provenance path on that same absolute root.
    cache_root = repository.parent.parent
    resumed = _load_resumed_result(
        cache_root,
        manifest_path,
        checkpoint_path,
        request=request,
        run_id=run_id,
        contract=contract,
        source_snapshot_sha256=source_snapshot_sha256,
        code_provenance=code_provenance,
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
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_provenance": code_provenance.payload(),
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
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_snapshot_sha256,
        "code_provenance": code_provenance.payload(),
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
    return _result_from_manifest(cache_root, manifest_path, manifest, manifest_sha, resumed=False)


def write_acquisition_run_summary(
    path: Path,
    *,
    cache_root: Path,
    run_id: str,
    contract: LocalGitContract,
    source_snapshot_path: Path,
    code_provenance: CodeProvenance,
    results: Sequence[RepositoryAcquisitionResult],
) -> str:
    """Write an immutable, credential-free run summary and return its SHA-256."""

    validate_run_id(run_id)
    code_provenance_from_payload(code_provenance.payload())
    cache_root = contained_evidence_path(cache_root, cache_root, expected="directory")
    expected_summary = cache_root / "runs" / run_id / "summary.json"
    if _absolute_lexical(path) != _absolute_lexical(expected_summary):
        raise EvidencePathError("run summary path differs from the validated run_id path")
    contained_evidence_path(cache_root, path, expected="file", allow_missing=True)
    contained_evidence_path(
        source_snapshot_path.parent,
        source_snapshot_path,
        expected="file",
    )
    states: dict[str, int] = {}
    failures: dict[str, int] = {}
    for result in results:
        states[result.state.value] = states.get(result.state.value, 0) + 1
        if result.failure_reason:
            failures[result.failure_reason.value] = failures.get(result.failure_reason.value, 0) + 1
    payload = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_path": str(source_snapshot_path),
        "source_snapshot_sha256": sha256_file(source_snapshot_path),
        "code_provenance": code_provenance.payload(),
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
    for result in results:
        contained_evidence_path(cache_root, result.manifest_path, expected="file")
        contained_evidence_path(cache_root, result.repository_path, expected="directory")
    content = _canonical_json(payload)
    _write_immutable(path, content)
    return hashlib.sha256(content).hexdigest()
