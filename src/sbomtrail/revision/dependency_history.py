"""Exact-tree historical dependency evidence for root and nested projects."""

from __future__ import annotations

import fnmatch
import re
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath

import yaml

from sbomtrail.revision.local_git import (
    CommitState,
    FirstParentHistory,
    GitBlobBatchReader,
    GitCommandError,
    changed_paths_by_commit,
    path_changes_by_commit,
    present_paths,
    read_blob,
)
from sbomtrail.revision.temporal import EvidenceClassification, shift_utc_calendar_months

_STRICT_DECISION_CACHE_MAX_ENTRIES = 4096


class DependencyEvidenceMode(StrEnum):
    """Keep the frozen human benchmark separate from the revised construct."""

    BENCHMARK_PRE_WINDOW = "benchmark_pre_window"
    REVISED_TWO_SIDED = "revised_two_sided"


@dataclass(frozen=True)
class PathFamily:
    family_id: str
    basenames: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()

    def matches(self, basename: str) -> bool:
        return basename in self.basenames or any(
            fnmatch.fnmatchcase(basename, pattern) for pattern in self.patterns
        )


@dataclass(frozen=True)
class EcosystemPathSpec:
    ecosystem: str
    manifest_basenames: tuple[str, ...]
    resolved_families: tuple[PathFamily, ...]
    manifest_patterns: tuple[str, ...] = ()
    excluded_path_segments: tuple[str, ...] = (
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
    )

    def is_manifest(self, path: str) -> bool:
        basename = PurePosixPath(path).name
        return basename in self.manifest_basenames or any(
            fnmatch.fnmatchcase(basename, pattern) for pattern in self.manifest_patterns
        )

    def dependency_family(self, path: str) -> str | None:
        basename = PurePosixPath(path).name
        for family in self.resolved_families:
            if family.matches(basename):
                return family.family_id
        return None

    def is_excluded(self, path: str) -> bool:
        return bool(set(PurePosixPath(path).parts) & set(self.excluded_path_segments))

    def git_pathspecs(self) -> tuple[str, ...]:
        basenames = set(self.manifest_basenames)
        patterns = set(self.manifest_patterns)
        for family in self.resolved_families:
            basenames.update(family.basenames)
            patterns.update(family.patterns)
        root = sorted(basenames | patterns)
        nested = [f":(glob)**/{value}" for value in root]
        return tuple([*root, *nested])


def load_ecosystem_path_specs(methodology_path: Path) -> dict[str, EcosystemPathSpec]:
    """Load exact manifest/dependency families from the frozen methodology."""

    payload = yaml.safe_load(methodology_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("unsupported methodology config")
    raw_ecosystems = payload.get("ecosystems")
    boundary = payload.get("project_boundaries")
    if not isinstance(raw_ecosystems, dict) or not isinstance(boundary, dict):
        raise ValueError("methodology lacks ecosystem or boundary rules")
    excluded = boundary.get("excluded_path_segments")
    if not isinstance(excluded, list) or not all(isinstance(item, str) for item in excluded):
        raise ValueError("invalid excluded path segments")
    specs: dict[str, EcosystemPathSpec] = {}
    for ecosystem, raw in raw_ecosystems.items():
        if not isinstance(ecosystem, str) or not isinstance(raw, dict):
            raise ValueError("invalid ecosystem config")
        manifests = raw.get("manifest_basenames", [])
        manifest_patterns = raw.get("manifest_patterns", [])
        families = raw.get("resolved_dependency_families", [])
        if not isinstance(manifests, list) or not isinstance(manifest_patterns, list):
            raise ValueError(f"invalid manifest rules: {ecosystem}")
        if not isinstance(families, list):
            raise ValueError(f"invalid dependency families: {ecosystem}")
        parsed_families: list[PathFamily] = []
        for family in families:
            if not isinstance(family, dict) or not isinstance(family.get("id"), str):
                raise ValueError(f"invalid dependency family: {ecosystem}")
            basenames = family.get("basenames", [])
            patterns = family.get("patterns", [])
            if not isinstance(basenames, list) or not isinstance(patterns, list):
                raise ValueError(f"invalid dependency paths: {ecosystem}/{family['id']}")
            parsed_families.append(
                PathFamily(
                    family["id"],
                    tuple(str(item) for item in basenames),
                    tuple(str(item) for item in patterns),
                )
            )
        specs[ecosystem] = EcosystemPathSpec(
            ecosystem=ecosystem,
            manifest_basenames=tuple(str(item) for item in manifests),
            manifest_patterns=tuple(str(item) for item in manifest_patterns),
            resolved_families=tuple(parsed_families),
            excluded_path_segments=tuple(excluded),
        )
    return specs


_EXACT_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?\s*={2,3}\s*[^\s*<>=!~;]+"
    r"(?:\s+--hash=sha256:[0-9a-fA-F]{64})*$"
)
_IMMUTABLE_VCS = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9._-]*\s*@\s*)?(?:git\+|https?://|ssh://).+@"
    r"[0-9a-fA-F]{40}(?:#[^\s]+)?$"
)


def strict_requirements_are_resolved(content: bytes) -> bool:
    """Qualify only environment-independent exact requirements lines."""

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    active = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        active += 1
        if line.startswith("-") or ";" in line or "\\" in line:
            return False
        if not _EXACT_REQUIREMENT.fullmatch(line) and not _IMMUTABLE_VCS.fullmatch(line):
            return False
    return active > 0


def _qualifying_family(
    history: FirstParentHistory,
    state: CommitState,
    path: str,
    spec: EcosystemPathSpec,
    *,
    blob_reader: GitBlobBatchReader | None = None,
    strict_decisions: OrderedDict[str, bool] | None = None,
) -> str | None:
    family = spec.dependency_family(path)
    if family != "strict_pinned_requirements":
        return family
    if blob_reader is None:
        content = read_blob(history, state.sha, path)
        return family if strict_requirements_are_resolved(content) else None
    blob = blob_reader.read_object(state.sha, path)
    if strict_decisions is not None and blob.object_id in strict_decisions:
        resolved = strict_decisions.pop(blob.object_id)
        strict_decisions[blob.object_id] = resolved
    else:
        resolved = strict_requirements_are_resolved(blob.content)
        if strict_decisions is not None:
            strict_decisions[blob.object_id] = resolved
            while len(strict_decisions) > _STRICT_DECISION_CACHE_MAX_ENTRIES:
                strict_decisions.popitem(last=False)
    return family if resolved else None


@dataclass(frozen=True)
class DependencyOccurrence:
    state: CommitState
    project_directory: str
    manifest_path: str
    dependency_path: str
    dependency_family: str


@dataclass(frozen=True)
class ProjectTreeState:
    state: CommitState
    manifest_paths: tuple[str, ...]
    dependency_occurrences: tuple[DependencyOccurrence, ...]


@dataclass(frozen=True)
class ProjectHistory:
    history: FirstParentHistory
    spec: EcosystemPathSpec
    tree_states: tuple[ProjectTreeState, ...]
    complete: bool
    errors: tuple[str, ...]

    @property
    def project_relevant_states(self) -> tuple[CommitState, ...]:
        return tuple(tree.state for tree in self.tree_states if tree.manifest_paths)

    @property
    def occurrences(self) -> tuple[DependencyOccurrence, ...]:
        return tuple(
            occurrence for tree in self.tree_states for occurrence in tree.dependency_occurrences
        )


@dataclass(frozen=True)
class DependencyEvidenceResult:
    classification: EvidenceClassification
    mode: DependencyEvidenceMode
    pre_boundary: date
    post_boundary: date | None
    pre_occurrence: DependencyOccurrence | None
    post_occurrence: DependencyOccurrence | None
    reason_code: str


def _directory(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent


def _scan_project_history(
    history: FirstParentHistory,
    spec: EcosystemPathSpec,
    *,
    blob_reader: GitBlobBatchReader,
) -> ProjectHistory:
    """Inspect candidate paths in every state, including paths later deleted."""
    tree_states: list[ProjectTreeState] = []
    errors: list[str] = []
    if not history.complete:
        return ProjectHistory(history, spec, (), False, tuple(f.value for f in history.failures))

    try:
        changes = path_changes_by_commit(history, pathspecs=spec.git_pathspecs())
    except GitCommandError as error:
        return ProjectHistory(history, spec, (), False, (str(error),))
    present: set[str] = set()
    dependency_families: dict[str, str | None] = {}
    strict_decisions: OrderedDict[str, bool] = OrderedDict()
    for state in history.states:
        state_changes = changes.get(state.sha, ())
        for change in state_changes:
            if change.status.startswith(("R", "C")):
                source, destination = change.paths
                if change.status.startswith("R"):
                    present.discard(source)
                    dependency_families.pop(source, None)
                present.add(destination)
                dependency_families.pop(destination, None)
            else:
                path = change.paths[0]
                if change.status.startswith("D"):
                    present.discard(path)
                    dependency_families.pop(path, None)
                else:
                    present.add(path)
                    dependency_families.pop(path, None)
        material_state = bool(state_changes) or state.ordinal in {0, len(history.states) - 1}
        if not material_state:
            continue
        filtered_present = {path for path in present if not spec.is_excluded(path)}
        manifests = tuple(sorted(path for path in filtered_present if spec.is_manifest(path)))
        dependencies = tuple(
            sorted(path for path in filtered_present if spec.dependency_family(path) is not None)
        )
        manifests_by_directory: dict[str, tuple[str, ...]] = {}
        for manifest in manifests:
            directory = _directory(manifest)
            manifests_by_directory[directory] = (
                *manifests_by_directory.get(directory, ()),
                manifest,
            )
        occurrences: list[DependencyOccurrence] = []
        for path in dependencies:
            if path not in dependency_families:
                try:
                    dependency_families[path] = _qualifying_family(
                        history,
                        state,
                        path,
                        spec,
                        blob_reader=blob_reader,
                        strict_decisions=strict_decisions,
                    )
                except GitCommandError as error:
                    errors.append(f"{state.sha}:{path}:{error}")
                    continue
            family = dependency_families.get(path)
            if family is None:
                continue
            directory = _directory(path)
            for manifest in manifests_by_directory.get(directory, ()):
                occurrences.append(
                    DependencyOccurrence(
                        state=state,
                        project_directory=directory,
                        manifest_path=manifest,
                        dependency_path=path,
                        dependency_family=family,
                    )
                )
        tree_states.append(
            ProjectTreeState(
                state=state,
                manifest_paths=manifests,
                dependency_occurrences=tuple(
                    sorted(
                        occurrences,
                        key=lambda item: (
                            item.project_directory,
                            item.dependency_family,
                            item.dependency_path,
                            item.manifest_path,
                        ),
                    )
                ),
            )
        )
    return ProjectHistory(
        history=history,
        spec=spec,
        tree_states=tuple(tree_states),
        complete=not errors,
        errors=tuple(errors),
    )


def scan_project_history(
    history: FirstParentHistory,
    spec: EcosystemPathSpec,
    *,
    blob_reader: GitBlobBatchReader | None = None,
) -> ProjectHistory:
    """Inspect candidate paths in every state, including paths later deleted.

    A population scan passes one reader for the repository.  Direct callers
    retain the original API and receive an equivalent temporary reader.
    """

    if blob_reader is not None:
        return _scan_project_history(history, spec, blob_reader=blob_reader)
    with GitBlobBatchReader(history.repository) as reader:
        return _scan_project_history(history, spec, blob_reader=reader)


def scan_project_history_dag_compatibility(
    history: FirstParentHistory,
    spec: EcosystemPathSpec,
    *,
    cutoff: date,
) -> ProjectHistory:
    """Inspect exact relevant DAG states for the frozen human construct.

    This intentionally differs from revised first-parent reconstruction: the
    frozen reviewers treated any qualifying commit reachable from the recorded
    default tip as default-branch history. It is used only by the compatibility
    replay and cannot define the revised proxy or longitudinal result.
    """

    if not history.complete:
        return ProjectHistory(history, spec, (), False, tuple(f.value for f in history.failures))
    try:
        changes = changed_paths_by_commit(
            history,
            pathspecs=spec.git_pathspecs(),
            first_parent=False,
        )
    except GitCommandError as error:
        return ProjectHistory(history, spec, (), False, (str(error),))
    known_paths = tuple(
        sorted({path for paths in changes.values() for path in paths if not spec.is_excluded(path)})
    )
    states_by_sha = {state.sha: state for state in history.states}
    tree_states: list[ProjectTreeState] = []
    errors: list[str] = []
    for sha in sorted(
        changes,
        key=lambda value: (
            states_by_sha[value].committer_at,
            states_by_sha[value].ordinal,
            value,
        ),
    ):
        state = states_by_sha.get(sha)
        if state is None or state.committer_at.date() > cutoff:
            continue
        try:
            present = present_paths(history, sha, known_paths)
        except GitCommandError as error:
            errors.append(f"{sha}:{error}")
            continue
        manifests = tuple(sorted(path for path in present if spec.is_manifest(path)))
        manifest_by_directory = {_directory(path): path for path in manifests}
        occurrences: list[DependencyOccurrence] = []
        for path in sorted(present):
            try:
                family = _qualifying_family(history, state, path, spec)
            except GitCommandError as error:
                errors.append(f"{sha}:{path}:{error}")
                continue
            manifest = manifest_by_directory.get(_directory(path))
            if family is None or manifest is None:
                continue
            occurrences.append(
                DependencyOccurrence(
                    state,
                    _directory(path),
                    manifest,
                    path,
                    family,
                )
            )
        tree_states.append(ProjectTreeState(state, manifests, tuple(occurrences)))
        if occurrences:
            break
    return ProjectHistory(history, spec, tuple(tree_states), not errors, tuple(errors))


def assess_dependency_evidence(
    project_history: ProjectHistory,
    *,
    proxy_at: datetime,
    window_months: int,
    mode: DependencyEvidenceMode,
) -> DependencyEvidenceResult:
    """Classify exact coexistence without using rename/copy inheritance."""
    if window_months <= 0:
        raise ValueError("window_months must be positive")
    pre_boundary = shift_utc_calendar_months(proxy_at, -window_months).date()
    post_boundary = (
        shift_utc_calendar_months(proxy_at, window_months).date()
        if mode is DependencyEvidenceMode.REVISED_TWO_SIDED
        else None
    )
    if not project_history.history.complete or not project_history.complete:
        return DependencyEvidenceResult(
            EvidenceClassification.INDETERMINATE,
            mode,
            pre_boundary,
            post_boundary,
            None,
            None,
            "incomplete_default_history_or_tree_enumeration",
        )

    pre_occurrences = tuple(
        occurrence
        for occurrence in project_history.occurrences
        if occurrence.state.committer_at.date() <= pre_boundary
    )
    pre_occurrence = pre_occurrences[-1] if pre_occurrences else None
    post_occurrence: DependencyOccurrence | None = None
    if post_boundary is not None:
        post_occurrences = tuple(
            occurrence
            for occurrence in project_history.occurrences
            if occurrence.state.committer_at.date() >= post_boundary
        )
        post_occurrence = post_occurrences[0] if post_occurrences else None

    if mode is DependencyEvidenceMode.BENCHMARK_PRE_WINDOW:
        positive = pre_occurrence is not None
        positive_reason = "manifest_and_dependency_coexist_on_or_before_pre_boundary"
        negative_reason = "complete_history_without_pre_boundary_coexistence"
    else:
        positive = pre_occurrence is not None and post_occurrence is not None
        positive_reason = "coexistence_observed_on_both_calendar_boundaries"
        negative_reason = "complete_history_without_two_sided_coexistence"
    return DependencyEvidenceResult(
        EvidenceClassification.POSITIVE if positive else EvidenceClassification.NEGATIVE,
        mode,
        pre_boundary,
        post_boundary,
        pre_occurrence,
        post_occurrence,
        positive_reason if positive else negative_reason,
    )
