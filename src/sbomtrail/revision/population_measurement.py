"""Outcome-free population measurement from pinned local-Git histories.

The module consumes the repository snapshot and immutable acquisition manifests.
It does not retrieve repositories, inspect remediation outcomes, or calculate a
feasibility decision.  Every absence claim is conditional on complete local
history and complete static workflow resolution.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections import Counter, OrderedDict
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, cast

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import yaml

from sbomtrail.io import sha256_file
from sbomtrail.revision.dependency_history import (
    DependencyEvidenceMode,
    ProjectHistory,
    assess_dependency_evidence,
    load_ecosystem_path_specs,
    scan_project_history,
)
from sbomtrail.revision.indirect_workflow import detect_checkout_resolution_requirements
from sbomtrail.revision.invocation import Decision, InvocationEvidence, qualify_shell
from sbomtrail.revision.local_git import (
    CommitState,
    FirstParentHistory,
    GitBlobBatchReader,
    GitBlobObject,
    GitCommandError,
    PathChange,
    path_changes_by_commit,
    present_paths,
    scan_first_parent_history,
)
from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    ACQUISITION_SOURCE_BUNDLE_PATHS,
    LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    CodeProvenance,
    code_provenance_from_payload,
    contained_evidence_path,
    validate_run_id,
)
from sbomtrail.revision.temporal import assess_temporal_observability
from sbomtrail.revision.workflow import WorkflowDecision, qualify_workflow_text

_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_WORKFLOW_PATH = re.compile(r"^\.github/workflows/[^/]+\.(?:yml|yaml)$")
_WORKFLOW_PARSE_CACHE_MAX_ENTRIES = 512


class MeasurementState(StrEnum):
    """Common output state; no state is a treatment or outcome label."""

    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class SnapshotRepository:
    github_node_id: str
    canonical_repository: str
    default_branch: str
    pinned_default_tip_sha: str


@dataclass(frozen=True)
class AcquisitionRecord:
    state: str
    failure_reason: str | None
    canonical_repository: str
    default_branch: str
    manifest_path: Path
    manifest_sha256: str
    repository_path: Path | None


@dataclass(frozen=True)
class AcquisitionSet:
    records: dict[tuple[str, str], AcquisitionRecord]
    code_provenance: CodeProvenance


@dataclass(frozen=True)
class TargetedCliEvidence:
    """One exact positive CLI leaf and its literal workflow directory."""

    evidence: InvocationEvidence
    project_directory: str


@dataclass(frozen=True)
class ManifestBoundEvidence:
    """One generator leaf paired to one contemporaneous project manifest."""

    evidence: InvocationEvidence
    project_directory: str
    manifest_path: str


@dataclass(frozen=True)
class RelevantWorkflowObservation:
    observation: WorkflowObservation
    bound_evidence: tuple[ManifestBoundEvidence, ...]


@dataclass(frozen=True)
class WorkflowObservation:
    state: CommitState
    path: str
    evidence: tuple[InvocationEvidence, ...]
    targeted_cli_evidence: tuple[TargetedCliEvidence, ...]


@dataclass(frozen=True)
class WorkflowBlobParse:
    """Parsed content for one content-addressed workflow blob."""

    object_id: str
    decision: WorkflowDecision | None
    requirements: tuple[str, ...]
    targeted_cli_evidence: tuple[TargetedCliEvidence, ...]
    error: str | None


@dataclass(frozen=True)
class WorkflowScan:
    classification: MeasurementState
    reason_code: str
    observations: tuple[WorkflowObservation, ...]
    unresolved_by_state: tuple[tuple[int, str], ...]
    material_state_count: int
    workflow_revision_count: int
    paths_examined: tuple[str, ...]

    @property
    def earliest_observation(self) -> WorkflowObservation | None:
        return self.observations[0] if self.observations else None


@dataclass(frozen=True)
class PopulationOutputs:
    workflow_ledger: Path
    pair_ledger: Path
    stage_counts: Path
    manifest: Path
    output_sha256: dict[str, str]


class _ReaderLease:
    """Own the one repository reader active in a population iteration."""

    def __init__(self) -> None:
        self._reader: GitBlobBatchReader | None = None

    def __enter__(self) -> _ReaderLease:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.close()

    def open(self, repository: Path) -> GitBlobBatchReader:
        self.close()
        self._reader = GitBlobBatchReader(repository)
        return self._reader

    def release(self, reader: GitBlobBatchReader) -> None:
        reader.close()
        if self._reader is reader:
            self._reader = None

    def close(self) -> None:
        reader = self._reader
        self._reader = None
        if reader is not None:
            reader.close()


WORKFLOW_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("github_node_id", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("default_branch", pa.string(), nullable=False),
        pa.field("pinned_default_tip_sha", pa.string(), nullable=False),
        pa.field("acquisition_state", pa.string(), nullable=False),
        pa.field("acquisition_reason", pa.string()),
        pa.field("acquisition_manifest_path", pa.string()),
        pa.field("acquisition_manifest_sha256", pa.string()),
        pa.field("history_complete", pa.bool_(), nullable=False),
        pa.field("history_state_count", pa.int64(), nullable=False),
        pa.field("workflow_material_state_count", pa.int64(), nullable=False),
        pa.field("workflow_revision_count", pa.int64(), nullable=False),
        pa.field("workflow_paths_examined_json", pa.string(), nullable=False),
        pa.field("direct_classification", pa.string(), nullable=False),
        pa.field("direct_reason_code", pa.string(), nullable=False),
        pa.field("earliest_direct_commit", pa.string()),
        pa.field("earliest_direct_committer_at", pa.timestamp("us", tz="UTC")),
        pa.field("earliest_direct_author_at", pa.timestamp("us", tz="UTC")),
        pa.field("earliest_direct_path", pa.string()),
        pa.field("direct_evidence_json", pa.string(), nullable=False),
        pa.field("unresolved_evidence_json", pa.string(), nullable=False),
        pa.field("source_snapshot_sha256", pa.string(), nullable=False),
        pa.field("methodology_sha256", pa.string(), nullable=False),
        pa.field("generator_registry_sha256", pa.string(), nullable=False),
        pa.field("code_commit", pa.string(), nullable=False),
    ]
)

PAIR_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("github_node_id", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("pinned_default_tip_sha", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("window_months", pa.int32(), nullable=False),
        pa.field("ecosystem_classification", pa.string(), nullable=False),
        pa.field("ecosystem_reason_code", pa.string(), nullable=False),
        pa.field("manifest_paths_json", pa.string(), nullable=False),
        pa.field("project_history_complete", pa.bool_(), nullable=False),
        pa.field("project_history_errors_json", pa.string(), nullable=False),
        pa.field("project_material_state_count", pa.int64(), nullable=False),
        pa.field("workflow_classification", pa.string(), nullable=False),
        pa.field("workflow_reason_code", pa.string(), nullable=False),
        pa.field("introduction_proxy_classification", pa.string(), nullable=False),
        pa.field("introduction_proxy_reason_code", pa.string(), nullable=False),
        pa.field("introduction_proxy_commit", pa.string()),
        pa.field("introduction_proxy_committer_at", pa.timestamp("us", tz="UTC")),
        pa.field("introduction_proxy_path", pa.string()),
        pa.field("introduction_proxy_evidence_json", pa.string(), nullable=False),
        pa.field("temporal_classification", pa.string(), nullable=False),
        pa.field("temporal_reason_code", pa.string(), nullable=False),
        pa.field("pre_boundary", pa.date32()),
        pa.field("post_boundary", pa.date32()),
        pa.field("temporal_pre_commit", pa.string()),
        pa.field("temporal_post_commit", pa.string()),
        pa.field("dependency_classification", pa.string(), nullable=False),
        pa.field("dependency_reason_code", pa.string(), nullable=False),
        pa.field("dependency_pre_commit", pa.string()),
        pa.field("dependency_pre_path", pa.string()),
        pa.field("dependency_post_commit", pa.string()),
        pa.field("dependency_post_path", pa.string()),
        pa.field("source_snapshot_sha256", pa.string(), nullable=False),
        pa.field("methodology_sha256", pa.string(), nullable=False),
        pa.field("generator_registry_sha256", pa.string(), nullable=False),
        pa.field("acquisition_manifest_sha256", pa.string()),
        pa.field("code_commit", pa.string(), nullable=False),
    ]
)

STAGE_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("stage", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string()),
        pa.field("window_months", pa.int32()),
        pa.field("classification", pa.string(), nullable=False),
        pa.field("count", pa.int64(), nullable=False),
        pa.field("source_snapshot_sha256", pa.string(), nullable=False),
        pa.field("methodology_sha256", pa.string(), nullable=False),
        pa.field("code_commit", pa.string(), nullable=False),
    ]
)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _read_json(path: Path) -> dict[str, Any]:
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"JSON root must be a mapping: {path}")
    return cast(dict[str, Any], loaded)


def _load_snapshots(path: Path) -> tuple[SnapshotRepository, ...]:
    table = pq.read_table(path)
    required = {
        "state",
        "github_node_id",
        "canonical_repository",
        "default_branch",
        "pinned_default_tip_sha",
    }
    missing = sorted(required - set(table.column_names))
    if missing:
        raise ValueError(f"repository snapshot lacks required columns: {missing}")
    by_key: dict[tuple[str, str], SnapshotRepository] = {}
    for raw in table.select(sorted(required)).to_pylist():
        if raw["state"] != "ELIGIBLE":
            continue
        if not all(isinstance(raw[key], str) and raw[key] for key in required - {"state"}):
            raise ValueError("eligible repository snapshot has missing identity fields")
        item = SnapshotRepository(
            github_node_id=raw["github_node_id"],
            canonical_repository=raw["canonical_repository"].lower(),
            default_branch=raw["default_branch"],
            pinned_default_tip_sha=raw["pinned_default_tip_sha"],
        )
        if not _SHA1.fullmatch(item.pinned_default_tip_sha):
            raise ValueError("eligible repository snapshot has invalid pinned tip")
        key = (item.github_node_id, item.pinned_default_tip_sha)
        previous = by_key.get(key)
        if previous is not None and previous != item:
            raise ValueError(f"conflicting snapshot identity for {key}")
        by_key[key] = item
    return tuple(by_key[key] for key in sorted(by_key))


def _load_acquisitions(
    summary_path: Path,
    *,
    cache_root: Path,
    source_snapshot_sha256: str,
    methodology_sha256: str,
    acquisition_code_commit: str,
) -> AcquisitionSet:
    cache_root = contained_evidence_path(cache_root, cache_root, expected="directory")
    summary_path = contained_evidence_path(cache_root, summary_path, expected="file")
    summary = _read_json(summary_path)
    summary_schema_version = summary.get("schema_version")
    if summary_schema_version not in {
        LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    }:
        raise ValueError("unsupported acquisition summary schema")
    if summary.get("source_snapshot_sha256") != source_snapshot_sha256:
        raise ValueError("acquisition summary source snapshot hash mismatch")
    if summary.get("methodology_sha256") != methodology_sha256:
        raise ValueError("acquisition summary methodology hash mismatch")
    if summary.get("access_profile") != "public_unauthenticated_only":
        raise ValueError("acquisition summary access profile mismatch")
    code_provenance = code_provenance_from_payload(summary.get("code_provenance"))
    if code_provenance.schema_version != summary_schema_version:
        raise ValueError("acquisition summary and provenance schema versions differ")
    if (
        summary_schema_version == LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION
        and code_provenance.executing_repository_role != PRIVATE_RESEARCH_WORKSPACE_ROLE
    ):
        raise ValueError("legacy acquisition is not a truthful private-workspace run")
    if code_provenance.generator_code_commit != acquisition_code_commit:
        raise ValueError("acquisition summary was not produced by the required code revision")
    if tuple(item.path for item in code_provenance.generator_source_files) != tuple(
        sorted(ACQUISITION_SOURCE_BUNDLE_PATHS)
    ):
        raise ValueError("acquisition summary source bundle path set mismatch")
    raw_manifests = summary.get("manifests")
    if not isinstance(raw_manifests, list):
        raise ValueError("acquisition summary manifests must be a list")
    if summary.get("repository_count") != len(raw_manifests):
        raise ValueError("acquisition summary repository count mismatch")
    summary_run_id = summary.get("run_id")
    if not isinstance(summary_run_id, str) or not summary_run_id:
        raise ValueError("acquisition summary run ID is missing")
    validate_run_id(summary_run_id)
    expected_summary = contained_evidence_path(
        cache_root,
        cache_root / "runs" / summary_run_id / "summary.json",
        expected="file",
    )
    if summary_path != expected_summary:
        raise ValueError("acquisition summary path does not match its run ID")
    records: dict[tuple[str, str], AcquisitionRecord] = {}
    observed_states: Counter[str] = Counter()
    observed_failures: Counter[str] = Counter()
    for index, reference in enumerate(raw_manifests):
        if not isinstance(reference, dict):
            raise ValueError(f"invalid acquisition manifest reference at {index}")
        relative = reference.get("manifest_path")
        expected_hash = reference.get("manifest_sha256")
        if not isinstance(relative, str) or not isinstance(expected_hash, str):
            raise ValueError(f"invalid acquisition manifest reference at {index}")
        manifest_path = contained_evidence_path(cache_root, cache_root / relative, expected="file")
        if sha256_file(manifest_path) != expected_hash:
            raise ValueError(f"acquisition manifest hash mismatch: {relative}")
        manifest = _read_json(manifest_path)
        if manifest.get("schema_version") != summary_schema_version:
            raise ValueError(f"unsupported acquisition manifest schema: {relative}")
        if manifest.get("source_snapshot_sha256") != source_snapshot_sha256:
            raise ValueError(f"manifest source hash mismatch: {relative}")
        if manifest.get("methodology_sha256") != methodology_sha256:
            raise ValueError(f"manifest methodology hash mismatch: {relative}")
        if manifest.get("access_profile") != "public_unauthenticated_only":
            raise ValueError(f"manifest access profile mismatch: {relative}")
        if manifest.get("code_provenance") != summary.get("code_provenance"):
            raise ValueError(f"manifest acquisition code provenance mismatch: {relative}")
        if manifest.get("run_id") != summary_run_id:
            raise ValueError(f"manifest run ID mismatch: {relative}")
        if reference.get("cache_key") != manifest.get("cache_key"):
            raise ValueError(f"manifest cache-key reference mismatch: {relative}")
        if reference.get("pinned_ref") != manifest.get("pinned_ref"):
            raise ValueError(f"manifest pinned-ref reference mismatch: {relative}")
        node_id = manifest.get("github_node_id")
        pinned_tip = manifest.get("pinned_default_tip_sha")
        state = manifest.get("state")
        canonical = manifest.get("canonical_repository")
        default_branch = manifest.get("default_branch")
        if not all(
            isinstance(value, str) and value
            for value in (node_id, pinned_tip, state, canonical, default_branch)
        ):
            raise ValueError(f"manifest identity is incomplete: {relative}")
        if manifest.get("pinned_ref") != f"refs/sbomtrail/pinned/{pinned_tip}":
            raise ValueError(f"manifest pinned ref does not match pinned tip: {relative}")
        if not _SHA1.fullmatch(cast(str, pinned_tip)):
            raise ValueError(f"manifest pinned tip is invalid: {relative}")
        expected_relative = (
            Path("runs")
            / summary_run_id
            / "manifests"
            / f"{manifest.get('cache_key')}-{pinned_tip}.json"
        ).as_posix()
        if relative != expected_relative:
            raise ValueError(f"manifest path does not match its frozen identity: {relative}")
        if state not in {"COMPLETE", "INDETERMINATE"}:
            raise ValueError(f"manifest has invalid acquisition state: {relative}")
        observed_states[cast(str, state)] += 1
        failure_reason = manifest.get("failure_reason")
        if failure_reason is not None:
            if not isinstance(failure_reason, str) or not failure_reason:
                raise ValueError(f"manifest failure reason is invalid: {relative}")
            observed_failures[failure_reason] += 1
        repository_path: Path | None = None
        if state == "COMPLETE":
            raw_repository_path = manifest.get("repository_path")
            checks = manifest.get("checks")
            clone_contract = manifest.get("clone_contract")
            expected_checks = {
                "pinned_tip_resolves",
                "is_shallow_repository_is_false",
                "complete_default_tip_ancestry_rev_list",
                "every_scientifically_examined_tree_and_blob_resolves",
                "git_fsck_connectivity_only_passes",
            }
            expected_clone = {
                "access_profile": "public_unauthenticated_only",
                "bare": True,
                "shallow": False,
                "single_branch": True,
                "partial_filter": "blob:none",
                "fetch_exact_pinned_tip": True,
                "tags": False,
                "submodules": False,
            }
            if (
                not isinstance(raw_repository_path, str)
                or not isinstance(checks, dict)
                or set(checks) != expected_checks
                or not all(value is True for value in checks.values())
                or clone_contract != expected_clone
                or manifest.get("resolved_tip") != pinned_tip
                or manifest.get("failure_reason") is not None
            ):
                raise ValueError(f"completed acquisition contract mismatch: {relative}")
            else:
                try:
                    repository_path = contained_evidence_path(
                        cache_root,
                        cache_root / raw_repository_path,
                        expected="directory",
                    )
                except RuntimeError:
                    state = "INDETERMINATE"
                    repository_path = None
        key = (cast(str, node_id), cast(str, pinned_tip))
        record = AcquisitionRecord(
            state=cast(str, state),
            failure_reason=failure_reason,
            canonical_repository=cast(str, canonical).lower(),
            default_branch=cast(str, default_branch),
            manifest_path=manifest_path,
            manifest_sha256=expected_hash,
            repository_path=repository_path,
        )
        previous = records.get(key)
        if previous is not None:
            raise ValueError(f"duplicate acquisition manifests for {key}")
        records[key] = record
    expected_state_counts = summary.get("state_counts")
    expected_failure_counts = summary.get("failure_counts")
    if expected_state_counts != dict(sorted(observed_states.items())):
        raise ValueError("acquisition summary state counts do not match manifests")
    if expected_failure_counts != dict(sorted(observed_failures.items())):
        raise ValueError("acquisition summary failure counts do not match manifests")
    return AcquisitionSet(records, code_provenance)


def _load_registry_ecosystems(path: Path) -> dict[str, frozenset[str]]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("unsupported generator registry")
    generators = payload.get("generators")
    if not isinstance(generators, list):
        raise ValueError("generator registry lacks generators")
    result: dict[str, frozenset[str]] = {}
    for item in generators:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("invalid generator registry entry")
        ecosystems = item.get("ecosystems")
        if not isinstance(ecosystems, list) or not all(
            isinstance(value, str) for value in ecosystems
        ):
            raise ValueError(f"invalid generator ecosystems: {item['id']}")
        result[item["id"]] = frozenset(ecosystems)
    return result


def _apply_workflow_changes(present: set[str], changes: tuple[PathChange, ...]) -> None:
    for change in changes:
        if change.status.startswith(("R", "C")):
            source, destination = change.paths
            if change.status.startswith("R") and _WORKFLOW_PATH.fullmatch(source):
                present.discard(source)
            if _WORKFLOW_PATH.fullmatch(destination):
                present.add(destination)
            continue
        path = change.paths[0]
        if not _WORKFLOW_PATH.fullmatch(path):
            continue
        if change.status.startswith("D"):
            present.discard(path)
        else:
            present.add(path)


def _invalidated_workflow_paths(change: PathChange) -> tuple[str, ...]:
    """Return paths whose tree object may change for one name-status record."""

    if change.status.startswith("R"):
        candidates = change.paths
    elif change.status.startswith("C"):
        candidates = (change.paths[1],)
    else:
        candidates = change.paths
    return tuple(path for path in candidates if _WORKFLOW_PATH.fullmatch(path))


def _mapping(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _literal_working_directory(
    workflow: dict[str, Any], job: dict[str, Any], step: dict[str, Any]
) -> str | None:
    raw: object = step.get("working-directory")
    if raw is None:
        for container in (job, workflow):
            raw = _mapping(_mapping(container.get("defaults")).get("run")).get("working-directory")
            if raw is not None:
                break
    if raw is None:
        return ""
    if not isinstance(raw, str) or "${{" in raw:
        return None
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts:
        return None
    normalized = path.as_posix().strip("/")
    return "" if normalized in {"", "."} else normalized


def _positive_cli_targets(text: str, registry_path: Path) -> tuple[TargetedCliEvidence, ...]:
    """Return exact evidence/directory pairs for positive CLI steps only.

    Action inputs and implicit repository-wide targets are intentionally not
    guessed.  Their repository-level signal remains visible but project
    relevance is indeterminate.
    """

    try:
        loaded = yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        return ()
    workflow = _mapping(loaded)
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return ()
    targets: list[TargetedCliEvidence] = []
    for job_id in sorted(jobs):
        job = _mapping(jobs[job_id])
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for raw_step in steps:
            step = _mapping(raw_step)
            run = step.get("run")
            directory = _literal_working_directory(workflow, job, step)
            if not isinstance(run, str) or directory is None:
                continue
            shell = step.get("shell")
            if not isinstance(shell, str) or not shell:
                shell = None
                for container in (job, workflow):
                    configured = _mapping(_mapping(container.get("defaults")).get("run")).get(
                        "shell"
                    )
                    if isinstance(configured, str) and configured:
                        shell = configured
                        break
            shell = shell.split()[0] if shell else "bash"
            targets.extend(
                TargetedCliEvidence(evidence, directory)
                for evidence in qualify_shell(run, shell, registry_path)
                if evidence.decision is Decision.POSITIVE
                and evidence.invocation_class == "direct_cli"
            )
    return tuple(
        sorted(
            targets,
            key=lambda target: (
                target.project_directory,
                target.evidence.generator_id or "",
                target.evidence.matched_value or "",
            ),
        )
    )


def _parse_workflow_blob(
    blob: GitBlobObject,
    *,
    registry_path: Path,
    parse_cache: OrderedDict[str, WorkflowBlobParse],
) -> WorkflowBlobParse:
    """Decode and qualify a blob through a bounded content-addressed cache."""

    cached = parse_cache.pop(blob.object_id, None)
    if cached is not None:
        parse_cache[blob.object_id] = cached
        return cached
    try:
        text = blob.content.decode("utf-8")
    except UnicodeDecodeError as error:
        parsed = WorkflowBlobParse(
            object_id=blob.object_id,
            decision=None,
            requirements=(),
            targeted_cli_evidence=(),
            error=str(error),
        )
    else:
        decision = qualify_workflow_text(text, registry_path)
        parsed = WorkflowBlobParse(
            object_id=blob.object_id,
            decision=decision,
            requirements=detect_checkout_resolution_requirements(text),
            targeted_cli_evidence=_positive_cli_targets(text, registry_path),
            error=None,
        )
    parse_cache[blob.object_id] = parsed
    while len(parse_cache) > _WORKFLOW_PARSE_CACHE_MAX_ENTRIES:
        parse_cache.popitem(last=False)
    return parsed


def _scan_workflow_history(
    history: FirstParentHistory,
    *,
    registry_path: Path,
    blob_reader: GitBlobBatchReader,
    workflow_changes: dict[str, tuple[PathChange, ...]],
) -> WorkflowScan:
    """Scan workflow states with unchanged-path and blob-OID carry-forward."""

    if not history.complete:
        return WorkflowScan(
            MeasurementState.INDETERMINATE,
            "INCOMPLETE_FIRST_PARENT_HISTORY",
            (),
            tuple((0, failure.value) for failure in history.failures),
            0,
            0,
            (),
        )
    present: set[str] = set()
    current: dict[str, WorkflowBlobParse] = {}
    observations: list[WorkflowObservation] = []
    unresolved: list[tuple[int, str]] = []
    examined: set[str] = set()
    parse_cache: OrderedDict[str, WorkflowBlobParse] = OrderedDict()
    material_count = 0
    revision_count = 0
    for state in history.states:
        state_changes = workflow_changes.get(state.sha, ())
        for change in state_changes:
            change_paths = set(_invalidated_workflow_paths(change))
            _apply_workflow_changes(present, (change,))
            for path in change_paths:
                current.pop(path, None)
        material = bool(state_changes) or state.ordinal in {0, len(history.states) - 1}
        if not material:
            continue
        material_count += 1
        revision_count += len(state_changes)
        for path in sorted(present):
            examined.add(path)
            parsed = current.get(path)
            if parsed is None:
                try:
                    parsed = _parse_workflow_blob(
                        blob_reader.read_object(state.sha, path),
                        registry_path=registry_path,
                        parse_cache=parse_cache,
                    )
                except GitCommandError as error:
                    unresolved.append((state.ordinal, f"WORKFLOW_BLOB_UNREADABLE:{path}:{error}"))
                    continue
                current[path] = parsed
            if parsed.error is not None:
                unresolved.append(
                    (state.ordinal, f"WORKFLOW_BLOB_UNREADABLE:{path}:{parsed.error}")
                )
                continue
            decision = parsed.decision
            if decision is None:
                unresolved.append((state.ordinal, f"WORKFLOW_BLOB_UNREADABLE:{path}"))
                continue
            unresolved.extend(
                (state.ordinal, f"STATIC_CONTEXT_UNAVAILABLE:{path}:{requirement}")
                for requirement in parsed.requirements
            )
            if decision.decision is Decision.INDETERMINATE:
                unresolved.append((state.ordinal, f"{decision.reason_code}:{path}"))
            if decision.decision is Decision.POSITIVE:
                positive = tuple(
                    evidence
                    for evidence in decision.evidence
                    if evidence.decision is Decision.POSITIVE
                )
                observations.append(
                    WorkflowObservation(
                        state,
                        path,
                        positive,
                        parsed.targeted_cli_evidence,
                    )
                )
    observations.sort(key=lambda item: (item.state.ordinal, item.path))
    unresolved = sorted(set(unresolved))
    if observations:
        classification = MeasurementState.POSITIVE
        reason = "QUALIFYING_DIRECT_GENERATOR_LEAF_OBSERVED"
    elif unresolved:
        classification = MeasurementState.INDETERMINATE
        reason = "ABSENCE_NOT_ESTABLISHED_DUE_TO_UNRESOLVED_INVOCATION_OR_BLOB"
    else:
        classification = MeasurementState.NEGATIVE
        reason = "COMPLETE_HISTORY_WITHOUT_DIRECT_OR_UNRESOLVED_INVOCATION"
    return WorkflowScan(
        classification,
        reason,
        tuple(observations),
        tuple(unresolved),
        material_count,
        revision_count,
        tuple(sorted(examined)),
    )


def scan_workflow_history(
    history: FirstParentHistory,
    *,
    registry_path: Path,
    blob_reader: GitBlobBatchReader | None = None,
) -> WorkflowScan:
    """Scan all material historical workflow states, including deleted paths."""

    try:
        workflow_changes = path_changes_by_commit(
            history,
            pathspecs=(
                ":(glob).github/workflows/*.yml",
                ":(glob).github/workflows/*.yaml",
            ),
        )
    except GitCommandError as error:
        return WorkflowScan(
            MeasurementState.INDETERMINATE,
            "WORKFLOW_HISTORY_ENUMERATION_FAILED",
            (),
            ((0, str(error)),),
            0,
            0,
            (),
        )
    if blob_reader is not None:
        return _scan_workflow_history(
            history,
            registry_path=registry_path,
            blob_reader=blob_reader,
            workflow_changes=workflow_changes,
        )
    with GitBlobBatchReader(history.repository) as reader:
        return _scan_workflow_history(
            history,
            registry_path=registry_path,
            blob_reader=reader,
            workflow_changes=workflow_changes,
        )


def _evidence_json(observation: WorkflowObservation | None) -> str:
    if observation is None:
        return "[]"
    return _json(
        [
            {
                **asdict(item),
                "decision": item.decision.value,
            }
            for item in observation.evidence
        ]
    )


def _earliest_evidence_json(scan: WorkflowScan) -> str:
    earliest = scan.earliest_observation
    if earliest is None:
        return "[]"
    return _json(
        [
            {
                "path": observation.path,
                "commit": observation.state.sha,
                "evidence": json.loads(_evidence_json(observation)),
                "targeted_cli_evidence": [
                    {
                        "project_directory": target.project_directory,
                        "evidence": {
                            **asdict(target.evidence),
                            "decision": target.evidence.decision.value,
                        },
                    }
                    for target in observation.targeted_cli_evidence
                ],
            }
            for observation in scan.observations
            if observation.state.ordinal == earliest.state.ordinal
        ]
    )


def _first_for_ecosystem(
    scan: WorkflowScan,
    ecosystem: str,
    generator_ecosystems: dict[str, frozenset[str]],
) -> WorkflowObservation | None:
    for observation in scan.observations:
        if any(
            evidence.generator_id is not None
            and ecosystem in generator_ecosystems.get(evidence.generator_id, frozenset())
            for evidence in observation.evidence
        ):
            return observation
    return None


def _first_relevant_for_ecosystem(
    scan: WorkflowScan,
    ecosystem: str,
    generator_ecosystems: dict[str, frozenset[str]],
    project_history: ProjectHistory,
    registry_path: Path,
    blob_reader: GitBlobBatchReader,
) -> tuple[RelevantWorkflowObservation | None, tuple[str, ...]]:
    """Link the same applicable CLI leaf to a manifest in its exact tree state."""

    candidate_manifests = _all_manifest_paths(project_history)
    candidate_workflows = scan.paths_examined
    candidate_states = {
        observation.state.ordinal: observation.state for observation in scan.observations
    }
    candidate_states.update(
        {tree.state.ordinal: tree.state for tree in project_history.tree_states}
    )
    errors: list[str] = []
    try:
        changes = path_changes_by_commit(
            project_history.history,
            pathspecs=(
                ":(glob).github/workflows/*.yml",
                ":(glob).github/workflows/*.yaml",
            ),
        )
    except GitCommandError as error:
        return None, (f"WORKFLOW_HISTORY_ENUMERATION_FAILED:{error}",)
    present_workflows: set[str] = set()
    content_by_path: dict[str, WorkflowBlobParse] = {}
    parse_cache: OrderedDict[str, WorkflowBlobParse] = OrderedDict()
    for state in project_history.history.states:
        state_changes = changes.get(state.sha, ())
        for change in state_changes:
            change_paths = set(_invalidated_workflow_paths(change))
            _apply_workflow_changes(present_workflows, (change,))
            for path in change_paths:
                content_by_path.pop(path, None)
        if state.ordinal not in candidate_states:
            continue
        try:
            contemporaneous = set(
                present_paths(
                    project_history.history,
                    state.sha,
                    (*candidate_manifests, *candidate_workflows),
                )
            )
        except GitCommandError as error:
            errors.append(f"{state.sha}:PROJECT_TREE_READ_FAILED:{error}")
            continue
        manifests_by_directory: dict[str, list[str]] = {}
        for path in contemporaneous:
            if not project_history.spec.is_manifest(path) or project_history.spec.is_excluded(path):
                continue
            directory = (
                "" if str(PurePosixPath(path).parent) == "." else str(PurePosixPath(path).parent)
            )
            manifests_by_directory.setdefault(directory, []).append(path)
        if not manifests_by_directory:
            continue
        workflows_at_state = contemporaneous.intersection(candidate_workflows).intersection(
            present_workflows
        )
        for workflow_path in sorted(workflows_at_state):
            parsed = content_by_path.get(workflow_path)
            if parsed is None:
                try:
                    parsed = _parse_workflow_blob(
                        blob_reader.read_object(state.sha, workflow_path),
                        registry_path=registry_path,
                        parse_cache=parse_cache,
                    )
                except GitCommandError as error:
                    errors.append(f"{state.sha}:WORKFLOW_BLOB_UNREADABLE:{workflow_path}:{error}")
                    continue
                content_by_path[workflow_path] = parsed
            if parsed.error is not None:
                errors.append(
                    f"{state.sha}:WORKFLOW_BLOB_UNREADABLE:{workflow_path}:{parsed.error}"
                )
                continue
            decision = parsed.decision
            if decision is None:
                errors.append(f"{state.sha}:WORKFLOW_BLOB_UNREADABLE:{workflow_path}")
                continue
            if decision.decision is not Decision.POSITIVE:
                continue
            evidence = tuple(
                item for item in decision.evidence if item.decision is Decision.POSITIVE
            )
            targets = parsed.targeted_cli_evidence
            applicable_targets = tuple(
                target
                for target in targets
                if target.evidence.generator_id is not None
                and ecosystem in generator_ecosystems.get(target.evidence.generator_id, frozenset())
            )
            bound = tuple(
                sorted(
                    (
                        ManifestBoundEvidence(
                            evidence=target.evidence,
                            project_directory=target.project_directory,
                            manifest_path=manifest_path,
                        )
                        for target in applicable_targets
                        for manifest_path in manifests_by_directory.get(
                            target.project_directory, ()
                        )
                    ),
                    key=lambda item: (
                        item.project_directory,
                        item.manifest_path,
                        item.evidence.generator_id or "",
                        item.evidence.matched_value or "",
                    ),
                )
            )
            if bound:
                observation = WorkflowObservation(state, workflow_path, evidence, targets)
                return RelevantWorkflowObservation(observation, bound), tuple(errors)
    return None, tuple(errors)


def _bound_evidence_json(relevant: RelevantWorkflowObservation) -> str:
    """Serialize only evidence actually joined to a same-tree manifest boundary."""

    return _json(
        [
            {
                "project_directory": item.project_directory,
                "manifest_path": item.manifest_path,
                "evidence": {
                    **asdict(item.evidence),
                    "decision": item.evidence.decision.value,
                },
            }
            for item in relevant.bound_evidence
        ]
    )


def _has_unresolved_before(scan: WorkflowScan, observation: WorkflowObservation) -> bool:
    return any(ordinal < observation.state.ordinal for ordinal, _reason in scan.unresolved_by_state)


def _all_manifest_paths(history: ProjectHistory) -> tuple[str, ...]:
    return tuple(sorted({path for state in history.tree_states for path in state.manifest_paths}))


def _not_measured_pair_fields(reason: str, *, indeterminate: bool) -> dict[str, object]:
    state = (
        MeasurementState.INDETERMINATE.value
        if indeterminate
        else MeasurementState.NOT_APPLICABLE.value
    )
    return {
        "introduction_proxy_classification": state,
        "introduction_proxy_reason_code": reason,
        "introduction_proxy_commit": None,
        "introduction_proxy_committer_at": None,
        "introduction_proxy_path": None,
        "introduction_proxy_evidence_json": "[]",
        "temporal_classification": state,
        "temporal_reason_code": reason,
        "pre_boundary": None,
        "post_boundary": None,
        "temporal_pre_commit": None,
        "temporal_post_commit": None,
        "dependency_classification": state,
        "dependency_reason_code": reason,
        "dependency_pre_commit": None,
        "dependency_pre_path": None,
        "dependency_post_commit": None,
        "dependency_post_path": None,
    }


def _write_parquet(path: Path, rows: list[dict[str, object]], schema: pa.Schema) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    table = pa.Table.from_pylist(rows, schema=schema)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        pq.write_table(
            table,
            temporary,
            compression="zstd",
            use_dictionary=False,
            write_statistics=True,
            version="2.6",
        )
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (_json(value) + "\n").encode()
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _methodology_windows(path: Path) -> tuple[int, ...]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw = (
        payload.get("temporal_observability", {}).get("windows_months")
        if isinstance(payload, dict)
        else None
    )
    if (
        not isinstance(raw, list)
        or not raw
        or not all(
            isinstance(value, int) and not isinstance(value, bool) and value > 0 for value in raw
        )
    ):
        raise ValueError("methodology temporal windows are invalid")
    return tuple(sorted(set(raw)))


def _measure_population(
    *,
    repository_snapshot: Path,
    acquisition_summary: Path,
    cache_root: Path,
    methodology_path: Path,
    registry_path: Path,
    output_directory: Path,
    run_id: str,
    code_commit: str,
    acquisition_code_commit: str,
    reader_lease: _ReaderLease,
) -> PopulationOutputs:
    """Measure pinned histories and write deterministic, provenance-rich ledgers."""

    if (
        not run_id
        or not _SHA1.fullmatch(code_commit)
        or not _SHA1.fullmatch(acquisition_code_commit)
    ):
        raise ValueError("run_id is required and code revisions must be lowercase Git SHA-1 values")
    source_sha = sha256_file(repository_snapshot)
    methodology_sha = sha256_file(methodology_path)
    registry_sha = sha256_file(registry_path)
    if not all(_SHA256.fullmatch(value) for value in (source_sha, methodology_sha, registry_sha)):
        raise AssertionError("unexpected SHA-256 representation")
    snapshots = _load_snapshots(repository_snapshot)
    acquisition_set = _load_acquisitions(
        acquisition_summary,
        cache_root=cache_root,
        source_snapshot_sha256=source_sha,
        methodology_sha256=methodology_sha,
        acquisition_code_commit=acquisition_code_commit,
    )
    acquisitions = acquisition_set.records
    specs = load_ecosystem_path_specs(methodology_path)
    windows = _methodology_windows(methodology_path)
    generator_ecosystems = _load_registry_ecosystems(registry_path)
    workflow_rows: list[dict[str, object]] = []
    pair_rows: list[dict[str, object]] = []
    acquisition_counts: Counter[str] = Counter()

    for snapshot in snapshots:
        acquisition = acquisitions.get((snapshot.github_node_id, snapshot.pinned_default_tip_sha))
        history: FirstParentHistory | None = None
        blob_reader: GitBlobBatchReader | None = None
        if acquisition is None:
            acquisition_state = "MISSING"
            acquisition_reason = "ACQUISITION_MANIFEST_MISSING"
            scan = WorkflowScan(
                MeasurementState.INDETERMINATE,
                acquisition_reason,
                (),
                ((0, acquisition_reason),),
                0,
                0,
                (),
            )
        elif acquisition.state != "COMPLETE" or acquisition.repository_path is None:
            acquisition_state = acquisition.state
            acquisition_reason = acquisition.failure_reason or "ACQUISITION_MANIFEST_INCOMPLETE"
            scan = WorkflowScan(
                MeasurementState.INDETERMINATE,
                acquisition_reason,
                (),
                ((0, acquisition_reason),),
                0,
                0,
                (),
            )
        elif (
            acquisition.canonical_repository != snapshot.canonical_repository
            or acquisition.default_branch != snapshot.default_branch
        ):
            acquisition_state = "INDETERMINATE"
            acquisition_reason = "ACQUISITION_IDENTITY_MISMATCH"
            scan = WorkflowScan(
                MeasurementState.INDETERMINATE,
                acquisition_reason,
                (),
                ((0, acquisition_reason),),
                0,
                0,
                (),
            )
        else:
            acquisition_state = "COMPLETE"
            acquisition_reason = None
            blob_reader = reader_lease.open(acquisition.repository_path)
            history = scan_first_parent_history(
                acquisition.repository_path, snapshot.pinned_default_tip_sha
            )
            scan = scan_workflow_history(
                history,
                registry_path=registry_path,
                blob_reader=blob_reader,
            )
        acquisition_counts[acquisition_state] += 1
        earliest = scan.earliest_observation
        workflow_rows.append(
            {
                "run_id": run_id,
                "github_node_id": snapshot.github_node_id,
                "canonical_repository": snapshot.canonical_repository,
                "default_branch": snapshot.default_branch,
                "pinned_default_tip_sha": snapshot.pinned_default_tip_sha,
                "acquisition_state": acquisition_state,
                "acquisition_reason": acquisition_reason,
                "acquisition_manifest_path": (
                    acquisition.manifest_path.relative_to(cache_root).as_posix()
                    if acquisition is not None
                    else None
                ),
                "acquisition_manifest_sha256": (
                    acquisition.manifest_sha256 if acquisition is not None else None
                ),
                "history_complete": history.complete if history is not None else False,
                "history_state_count": len(history.states) if history is not None else 0,
                "workflow_material_state_count": scan.material_state_count,
                "workflow_revision_count": scan.workflow_revision_count,
                "workflow_paths_examined_json": _json(scan.paths_examined),
                "direct_classification": scan.classification.value,
                "direct_reason_code": scan.reason_code,
                "earliest_direct_commit": earliest.state.sha if earliest else None,
                "earliest_direct_committer_at": earliest.state.committer_at if earliest else None,
                "earliest_direct_author_at": earliest.state.author_at if earliest else None,
                "earliest_direct_path": earliest.path if earliest else None,
                "direct_evidence_json": _earliest_evidence_json(scan),
                "unresolved_evidence_json": _json(scan.unresolved_by_state),
                "source_snapshot_sha256": source_sha,
                "methodology_sha256": methodology_sha,
                "generator_registry_sha256": registry_sha,
                "code_commit": code_commit,
            }
        )
        if history is None or not history.complete or acquisition is None:
            incomplete_reason = acquisition_reason or scan.reason_code
            for ecosystem in sorted(specs):
                for window in windows:
                    row: dict[str, object] = {
                        "run_id": run_id,
                        "github_node_id": snapshot.github_node_id,
                        "canonical_repository": snapshot.canonical_repository,
                        "pinned_default_tip_sha": snapshot.pinned_default_tip_sha,
                        "ecosystem": ecosystem,
                        "window_months": window,
                        "ecosystem_classification": MeasurementState.INDETERMINATE.value,
                        "ecosystem_reason_code": incomplete_reason,
                        "manifest_paths_json": "[]",
                        "project_history_complete": False,
                        "project_history_errors_json": _json([incomplete_reason]),
                        "project_material_state_count": 0,
                        "workflow_classification": MeasurementState.INDETERMINATE.value,
                        "workflow_reason_code": incomplete_reason,
                        "source_snapshot_sha256": source_sha,
                        "methodology_sha256": methodology_sha,
                        "generator_registry_sha256": registry_sha,
                        "acquisition_manifest_sha256": (
                            acquisition.manifest_sha256 if acquisition else None
                        ),
                        "code_commit": code_commit,
                    }
                    row.update(_not_measured_pair_fields(incomplete_reason, indeterminate=True))
                    pair_rows.append(row)
            if blob_reader is not None:
                reader_lease.release(blob_reader)
            continue
        assert blob_reader is not None
        for ecosystem, spec in sorted(specs.items()):
            project = scan_project_history(history, spec, blob_reader=blob_reader)
            manifests = _all_manifest_paths(project)
            repository_observation = _first_for_ecosystem(scan, ecosystem, generator_ecosystems)
            relevant, relevance_errors = _first_relevant_for_ecosystem(
                scan,
                ecosystem,
                generator_ecosystems,
                project,
                registry_path,
                blob_reader,
            )
            observation = relevant.observation if relevant is not None else None
            unresolved_before = observation is not None and _has_unresolved_before(
                scan, observation
            )
            if manifests:
                ecosystem_state = MeasurementState.POSITIVE
                ecosystem_reason = "HISTORICAL_TARGET_MANIFEST_OBSERVED"
            elif project.complete:
                ecosystem_state = MeasurementState.NEGATIVE
                ecosystem_reason = "COMPLETE_HISTORY_WITHOUT_TARGET_MANIFEST"
            else:
                ecosystem_state = MeasurementState.INDETERMINATE
                ecosystem_reason = "ECOSYSTEM_HISTORY_ENUMERATION_INCOMPLETE"
            if ecosystem_state is not MeasurementState.POSITIVE:
                workflow_state = (
                    MeasurementState.NOT_APPLICABLE
                    if ecosystem_state is MeasurementState.NEGATIVE
                    else MeasurementState.INDETERMINATE
                )
                workflow_reason = ecosystem_reason
            elif observation is not None:
                workflow_state = MeasurementState.POSITIVE
                workflow_reason = "DIRECT_CLI_LINKED_TO_PROJECT_BOUNDARY"
            elif relevance_errors:
                workflow_state = MeasurementState.INDETERMINATE
                workflow_reason = "PROJECT_BOUNDARY_TREE_READ_FAILED"
            elif repository_observation is not None:
                workflow_state = MeasurementState.INDETERMINATE
                workflow_reason = "PROJECT_BOUNDARY_RELEVANCE_NOT_ESTABLISHED"
            elif scan.unresolved_by_state:
                workflow_state = MeasurementState.INDETERMINATE
                workflow_reason = "NO_ECOSYSTEM_DIRECT_LEAF_AND_UNRESOLVED_INVOCATION"
            else:
                workflow_state = MeasurementState.NEGATIVE
                workflow_reason = "COMPLETE_HISTORY_WITHOUT_ECOSYSTEM_DIRECT_LEAF"
            for window in windows:
                common: dict[str, object] = {
                    "run_id": run_id,
                    "github_node_id": snapshot.github_node_id,
                    "canonical_repository": snapshot.canonical_repository,
                    "pinned_default_tip_sha": snapshot.pinned_default_tip_sha,
                    "ecosystem": ecosystem,
                    "window_months": window,
                    "ecosystem_classification": ecosystem_state.value,
                    "ecosystem_reason_code": ecosystem_reason,
                    "manifest_paths_json": _json(manifests),
                    "project_history_complete": project.complete and not relevance_errors,
                    "project_history_errors_json": _json((*project.errors, *relevance_errors)),
                    "project_material_state_count": len(project.tree_states),
                    "workflow_classification": workflow_state.value,
                    "workflow_reason_code": workflow_reason,
                    "source_snapshot_sha256": source_sha,
                    "methodology_sha256": methodology_sha,
                    "generator_registry_sha256": registry_sha,
                    "acquisition_manifest_sha256": acquisition.manifest_sha256,
                    "code_commit": code_commit,
                }
                if ecosystem_state is not MeasurementState.POSITIVE:
                    common.update(
                        _not_measured_pair_fields(
                            ecosystem_reason,
                            indeterminate=(ecosystem_state is MeasurementState.INDETERMINATE),
                        )
                    )
                    pair_rows.append(common)
                    continue
                if observation is None:
                    common.update(
                        _not_measured_pair_fields(
                            workflow_reason,
                            indeterminate=workflow_state is MeasurementState.INDETERMINATE,
                        )
                    )
                    pair_rows.append(common)
                    continue
                if unresolved_before:
                    common.update(
                        _not_measured_pair_fields(
                            "UNRESOLVED_STATE_BEFORE_FIRST_OBSERVED_DIRECT_SIGNAL",
                            indeterminate=True,
                        )
                    )
                    pair_rows.append(common)
                    continue
                temporal = assess_temporal_observability(
                    history,
                    proxy_at=observation.state.committer_at,
                    project_relevant_states=project.project_relevant_states,
                    window_months=window,
                    project_history_complete=project.complete,
                )
                common.update(
                    {
                        "introduction_proxy_classification": MeasurementState.POSITIVE.value,
                        "introduction_proxy_reason_code": (
                            "FIRST_ECOSYSTEM_APPLICABLE_DIRECT_SIGNAL"
                        ),
                        "introduction_proxy_commit": observation.state.sha,
                        "introduction_proxy_committer_at": observation.state.committer_at,
                        "introduction_proxy_path": observation.path,
                        "introduction_proxy_evidence_json": _bound_evidence_json(
                            cast(RelevantWorkflowObservation, relevant)
                        ),
                        "temporal_classification": temporal.classification.value,
                        "temporal_reason_code": temporal.reason_code,
                        "pre_boundary": temporal.pre_boundary,
                        "post_boundary": temporal.post_boundary,
                        "temporal_pre_commit": temporal.pre_commit.sha
                        if temporal.pre_commit
                        else None,
                        "temporal_post_commit": temporal.post_commit.sha
                        if temporal.post_commit
                        else None,
                    }
                )
                if ecosystem == "Maven" or not spec.resolved_families:
                    common.update(
                        {
                            "dependency_classification": MeasurementState.NOT_APPLICABLE.value,
                            "dependency_reason_code": (
                                "NO_ECOSYSTEM_STANDARD_RESOLVED_LOCK_CONSTRUCT"
                            ),
                            "dependency_pre_commit": None,
                            "dependency_pre_path": None,
                            "dependency_post_commit": None,
                            "dependency_post_path": None,
                        }
                    )
                else:
                    dependency = assess_dependency_evidence(
                        project,
                        proxy_at=observation.state.committer_at,
                        window_months=window,
                        mode=DependencyEvidenceMode.REVISED_TWO_SIDED,
                    )
                    common.update(
                        {
                            "dependency_classification": dependency.classification.value,
                            "dependency_reason_code": dependency.reason_code,
                            "dependency_pre_commit": (
                                dependency.pre_occurrence.state.sha
                                if dependency.pre_occurrence
                                else None
                            ),
                            "dependency_pre_path": (
                                dependency.pre_occurrence.dependency_path
                                if dependency.pre_occurrence
                                else None
                            ),
                            "dependency_post_commit": (
                                dependency.post_occurrence.state.sha
                                if dependency.post_occurrence
                                else None
                            ),
                            "dependency_post_path": (
                                dependency.post_occurrence.dependency_path
                                if dependency.post_occurrence
                                else None
                            ),
                        }
                    )
                pair_rows.append(common)

        reader_lease.release(blob_reader)

    workflow_rows.sort(
        key=lambda row: (str(row["github_node_id"]), str(row["pinned_default_tip_sha"]))
    )
    pair_rows.sort(
        key=lambda row: (
            str(row["github_node_id"]),
            str(row["pinned_default_tip_sha"]),
            str(row["ecosystem"]),
            int(cast(int, row["window_months"])),
        )
    )
    stage_rows: list[dict[str, object]] = []

    def add_counts(
        stage: str,
        counts: Counter[tuple[str | None, int | None, str]],
    ) -> None:
        for (ecosystem, window, classification), count in sorted(
            counts.items(), key=lambda item: (item[0][0] or "", item[0][1] or 0, item[0][2])
        ):
            stage_rows.append(
                {
                    "run_id": run_id,
                    "stage": stage,
                    "ecosystem": ecosystem,
                    "window_months": window,
                    "classification": classification,
                    "count": count,
                    "source_snapshot_sha256": source_sha,
                    "methodology_sha256": methodology_sha,
                    "code_commit": code_commit,
                }
            )

    add_counts(
        "acquisition",
        Counter({(None, None, state): count for state, count in acquisition_counts.items()}),
    )
    add_counts(
        "workflow_direct",
        Counter((None, None, str(row["direct_classification"])) for row in workflow_rows),
    )
    add_counts(
        "ecosystem_detection",
        Counter(
            (ecosystem, None, classification)
            for _node, _tip, ecosystem, classification in {
                (
                    str(row["github_node_id"]),
                    str(row["pinned_default_tip_sha"]),
                    str(row["ecosystem"]),
                    str(row["ecosystem_classification"]),
                )
                for row in pair_rows
            }
        ),
    )
    add_counts(
        "repository_ecosystem_workflow",
        Counter(
            (ecosystem, None, classification)
            for _node, _tip, ecosystem, classification in {
                (
                    str(row["github_node_id"]),
                    str(row["pinned_default_tip_sha"]),
                    str(row["ecosystem"]),
                    str(row["workflow_classification"]),
                )
                for row in pair_rows
            }
        ),
    )
    add_counts(
        "temporal_observability",
        Counter(
            (
                str(row["ecosystem"]),
                int(cast(int, row["window_months"])),
                str(row["temporal_classification"]),
            )
            for row in pair_rows
        ),
    )
    add_counts(
        "dependency_evidence",
        Counter(
            (
                str(row["ecosystem"]),
                int(cast(int, row["window_months"])),
                str(row["dependency_classification"]),
            )
            for row in pair_rows
        ),
    )

    output_directory.mkdir(parents=True, exist_ok=True)
    workflow_path = output_directory / "repository_workflow_ledger.parquet"
    pair_path = output_directory / "repository_ecosystem_ledger.parquet"
    stage_path = output_directory / "source_stage_counts.parquet"
    manifest_path = output_directory / "measurement_manifest.json"
    _write_parquet(workflow_path, workflow_rows, WORKFLOW_SCHEMA)
    _write_parquet(pair_path, pair_rows, PAIR_SCHEMA)
    _write_parquet(stage_path, stage_rows, STAGE_SCHEMA)
    output_hashes = {
        workflow_path.name: sha256_file(workflow_path),
        pair_path.name: sha256_file(pair_path),
        stage_path.name: sha256_file(stage_path),
    }
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "code_commit": code_commit,
        "construct_scope": "outcome_free_population_measurement_only",
        "workflow_population_role": "direct_primary_lower_bound",
        "indirect_resolution_status": (
            "not_run_without_materialized_pinned_checkout; "
            "unresolved_indirection_prevents_negative_classification"
        ),
        "feasibility_decision_computed": False,
        "inputs": {
            "repository_snapshot_sha256": source_sha,
            "acquisition_summary_sha256": sha256_file(acquisition_summary),
            "acquisition_code_commit": acquisition_code_commit,
            "acquisition_source_bundle_sha256": (
                acquisition_set.code_provenance.generator_source_bundle_sha256
            ),
            "methodology_sha256": methodology_sha,
            "generator_registry_sha256": registry_sha,
        },
        "history_contract": {
            "ancestry": "unlimited_first_parent_to_pinned_tip",
            "workflow_paths": [".github/workflows/*.yml", ".github/workflows/*.yaml"],
            "current_snapshot_required": False,
            "indirect_without_checkout_context": "INDETERMINATE_FOR_ABSENCE",
            "dependency_mode": DependencyEvidenceMode.REVISED_TWO_SIDED.value,
        },
        "row_counts": {
            workflow_path.name: len(workflow_rows),
            pair_path.name: len(pair_rows),
            stage_path.name: len(stage_rows),
        },
        "outputs_sha256": output_hashes,
    }
    _write_json(manifest_path, manifest)
    output_hashes[manifest_path.name] = sha256_file(manifest_path)
    return PopulationOutputs(
        workflow_path,
        pair_path,
        stage_path,
        manifest_path,
        output_hashes,
    )


def measure_population(
    *,
    repository_snapshot: Path,
    acquisition_summary: Path,
    cache_root: Path,
    methodology_path: Path,
    registry_path: Path,
    output_directory: Path,
    run_id: str,
    code_commit: str,
    acquisition_code_commit: str,
) -> PopulationOutputs:
    """Measure pinned histories and deterministically close every Git reader."""

    with _ReaderLease() as reader_lease:
        return _measure_population(
            repository_snapshot=repository_snapshot,
            acquisition_summary=acquisition_summary,
            cache_root=cache_root,
            methodology_path=methodology_path,
            registry_path=registry_path,
            output_directory=output_directory,
            run_id=run_id,
            code_commit=code_commit,
            acquisition_code_commit=acquisition_code_commit,
            reader_lease=reader_lease,
        )
