from __future__ import annotations

import io
import os
import shutil
import subprocess
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import sbomtrail.revision.dependency_history as dependency_history
from sbomtrail.revision import (
    DependencyEvidenceMode,
    EcosystemPathSpec,
    EvidenceClassification,
    PathFamily,
    assess_dependency_evidence,
    assess_temporal_observability,
    collect_lineage_diagnostics,
    find_introduction_proxy,
    path_exists,
    scan_first_parent_history,
    scan_project_history,
    shift_utc_calendar_months,
)
from sbomtrail.revision.dependency_history import (
    _STRICT_DECISION_CACHE_MAX_ENTRIES,
    _qualifying_family,
    load_ecosystem_path_specs,
    strict_requirements_are_resolved,
)
from sbomtrail.revision.local_git import (
    CommitState,
    FirstParentHistory,
    GitBlobBatchReader,
    GitBlobObject,
    GitCommandError,
    PathChange,
    read_blob,
)

NPM_SPEC = EcosystemPathSpec(
    ecosystem="npm",
    manifest_basenames=("package.json",),
    resolved_families=(PathFamily("npm", ("package-lock.json",)),),
)
PYPI_REQUIREMENTS_SPEC = EcosystemPathSpec(
    ecosystem="PyPI",
    manifest_basenames=("pyproject.toml",),
    resolved_families=(PathFamily("strict_pinned_requirements", patterns=("requirements*.txt",)),),
)


def _git(repository: Path, *arguments: str, environment: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    return completed.stdout.strip()


def _initialize(repository: Path) -> None:
    repository.mkdir()
    _git(repository, "init", "-b", "main")
    _git(repository, "config", "user.name", "History Test")
    _git(repository, "config", "user.email", "history@example.invalid")


def _commit(repository: Path, message: str, when: datetime) -> str:
    environment = os.environ.copy()
    timestamp = when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    environment["GIT_AUTHOR_DATE"] = timestamp
    environment["GIT_COMMITTER_DATE"] = timestamp
    _git(repository, "add", "-A", environment=environment)
    _git(repository, "commit", "--allow-empty", "-m", message, environment=environment)
    return _git(repository, "rev-parse", "HEAD")


def _write(repository: Path, relative_path: str, content: str = "{}\n") -> None:
    path = repository / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _naive_dependency_projection(
    history: FirstParentHistory,
    spec: EcosystemPathSpec,
) -> tuple[tuple[str, str, str, str], ...]:
    """Independent exact-tree projection using one Git read per state/path."""

    rows: list[tuple[str, str, str, str]] = []
    for state in history.states:
        raw_paths = _git(
            history.repository,
            "ls-tree",
            "-r",
            "-z",
            "--name-only",
            state.sha,
        )
        present = {path for path in raw_paths.split("\0") if path and not spec.is_excluded(path)}
        manifests_by_directory: dict[str, list[str]] = {}
        for manifest in sorted(path for path in present if spec.is_manifest(path)):
            parent = str(Path(manifest).parent).replace("\\", "/")
            directory = "" if parent == "." else parent
            manifests_by_directory.setdefault(directory, []).append(manifest)
        for dependency in sorted(present):
            family = spec.dependency_family(dependency)
            if family is None:
                continue
            if family == "strict_pinned_requirements" and not strict_requirements_are_resolved(
                read_blob(history, state.sha, dependency)
            ):
                continue
            parent = str(Path(dependency).parent).replace("\\", "/")
            directory = "" if parent == "." else parent
            rows.extend(
                (state.sha, manifest, dependency, family)
                for manifest in manifests_by_directory.get(directory, ())
            )
    return tuple(rows)


def test_utc_calendar_month_shift_clamps_month_end() -> None:
    value = datetime(2024, 3, 31, 23, 30, tzinfo=UTC)
    assert shift_utc_calendar_months(value, -1) == datetime(2024, 2, 29, 23, 30, tzinfo=UTC)
    assert shift_utc_calendar_months(value, 10) == datetime(2025, 1, 31, 23, 30, tzinfo=UTC)
    with pytest.raises(ValueError, match="timezone-aware"):
        shift_utc_calendar_months(value.replace(tzinfo=None), 1)


def test_batch_reader_reuses_content_by_object_id_and_fails_missing_objects(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "batch"
    _initialize(repository)
    base = datetime(2024, 1, 1, tzinfo=UTC)
    _write(repository, "old.txt", "same\n")
    first = _commit(repository, "first", base)
    _git(repository, "mv", "old.txt", "new.txt")
    second = _commit(repository, "rename", base + timedelta(days=1))
    history = scan_first_parent_history(repository, second)

    with GitBlobBatchReader(repository) as reader:
        old = reader.read_object(first, "old.txt")
        new = reader.read_object(second, "new.txt")
        assert old.object_id == new.object_id
        assert old.content == new.content == b"same\n"
        assert reader.request_count == 2
        with pytest.raises(GitCommandError, match="missing object"):
            reader.read_object(second, "missing.txt")
    assert history.complete


def test_batch_reader_rejects_malformed_object_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(b"malformed-header\0")
            self.stderr = io.BytesIO()

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    process = FakeProcess()
    monkeypatch.setattr(
        GitBlobBatchReader,
        "_start",
        lambda self: setattr(self, "_process", process),
    )
    with GitBlobBatchReader(Path(".")) as reader, pytest.raises(GitCommandError, match="malformed"):
        reader.read_object("a" * 40, "blob.txt")


def test_batch_reader_consumes_non_blob_payload_before_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(
                b"t" * 40 + b" tree 4\0root\0" + b"b" * 40 + b" blob 4\0data\0"
            )
            self.stderr = io.BytesIO()

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    process = FakeProcess()
    monkeypatch.setattr(
        GitBlobBatchReader,
        "_start",
        lambda self: setattr(self, "_process", process),
    )
    with GitBlobBatchReader(Path(".")) as reader:
        with pytest.raises(GitCommandError, match="returned tree"):
            reader.read_object("a" * 40, "tree")
        assert reader.read_object("b" * 40, "blob.txt").content == b"data"


def test_batch_reader_reads_newline_path_without_protocol_ambiguity(tmp_path: Path) -> None:
    repository = tmp_path / "newline-path"
    _initialize(repository)
    path = "line\nbreak.txt"
    _write(repository, path, "newline-safe\n")
    commit = _commit(repository, "newline path", datetime(2024, 1, 1, tzinfo=UTC))

    with GitBlobBatchReader(repository) as reader:
        assert reader.read(commit, path) == b"newline-safe\n"


def test_batch_reader_uses_buffered_stdout_and_cannot_deadlock_on_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(b"a" * 40 + b" blob 4\0data\0")

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    observed: dict[str, object] = {}

    def fake_popen(*args: object, **kwargs: object) -> FakeProcess:
        observed.update(kwargs)
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    with GitBlobBatchReader(Path(".")) as reader:
        assert reader.read("b" * 40, "blob.txt") == b"data"
    assert observed["stderr"] is subprocess.DEVNULL
    assert observed["bufsize"] == -1


def test_batch_reader_transport_retains_no_request_or_blob_cache(tmp_path: Path) -> None:
    repository = tmp_path / "bounded-reader"
    _initialize(repository)
    _write(repository, "blob.txt", "same\n")
    commit = _commit(repository, "blob", datetime(2024, 1, 1, tzinfo=UTC))

    with GitBlobBatchReader(repository) as reader:
        for _ in range(1_000):
            assert reader.read(commit, "blob.txt") == b"same\n"
        assert reader.request_count == 1_000
        assert set(vars(reader)) == {"repository", "_process", "request_count"}


def test_batch_readers_are_isolated_by_repository(tmp_path: Path) -> None:
    repositories: list[tuple[Path, str, bytes]] = []
    for name, content in (("one", "first\n"), ("two", "second\n")):
        repository = tmp_path / name
        _initialize(repository)
        _write(repository, "blob.txt", content)
        commit = _commit(repository, name, datetime(2024, 1, 1, tzinfo=UTC))
        repositories.append((repository, commit, content.encode()))

    first, second = repositories
    with (
        GitBlobBatchReader(first[0]) as first_reader,
        GitBlobBatchReader(second[0]) as second_reader,
    ):
        assert first_reader.read(first[1], "blob.txt") == first[2]
        assert second_reader.read(second[1], "blob.txt") == second[2]


def test_dependency_decision_cache_has_a_hard_entry_bound() -> None:
    class FakeReader:
        def __init__(self) -> None:
            self.index = 0

        def read_object(self, _commit_sha: str, _path: str) -> GitBlobObject:
            self.index += 1
            return GitBlobObject(f"{self.index:040x}", b"alpha==1.2.3\n")

    state = CommitState(
        0,
        "a" * 40,
        datetime(2024, 1, 1, tzinfo=UTC),
        datetime(2024, 1, 1, tzinfo=UTC),
    )
    history = FirstParentHistory(Path("."), state.sha, state.sha, (state,), ())
    cache: OrderedDict[str, bool] = OrderedDict()
    reader = FakeReader()
    for _ in range(_STRICT_DECISION_CACHE_MAX_ENTRIES + 20):
        assert (
            _qualifying_family(
                history,
                state,
                "requirements.txt",
                PYPI_REQUIREMENTS_SPEC,
                blob_reader=reader,  # type: ignore[arg-type]
                strict_decisions=cache,
            )
            == "strict_pinned_requirements"
        )
    assert len(cache) == _STRICT_DECISION_CACHE_MAX_ENTRIES
    assert f"{1:040x}" not in cache


def test_dependency_scan_carries_unchanged_strict_requirements_content(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "dependency-cache"
    _initialize(repository)
    base = datetime(2024, 1, 1, tzinfo=UTC)
    _write(repository, "pyproject.toml", "[project]\nname = 'fixture'\n")
    _write(repository, "requirements.txt", "alpha==1.2.3\n")
    _commit(repository, "requirements", base)
    for index in range(80):
        _commit(repository, f"empty-{index}", base + timedelta(days=index + 1))
    history = scan_first_parent_history(repository, "HEAD")
    with GitBlobBatchReader(repository) as reader:
        project = scan_project_history(history, PYPI_REQUIREMENTS_SPEC, blob_reader=reader)
        assert project.complete
        assert project.occurrences
        assert reader.request_count == 1


def test_dependency_scan_preserves_copy_source_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = tmp_path / "forced-dependency-copy"
    _initialize(repository)
    base = datetime(2024, 1, 1, tzinfo=UTC)
    _write(repository, "pyproject.toml", "[project]\nname = 'fixture'\n")
    _write(repository, "requirements.txt", "alpha==1.2.3\n")
    first = _commit(repository, "source", base)
    shutil.copyfile(repository / "requirements.txt", repository / "requirements-copy.txt")
    _git(repository, "add", "requirements-copy.txt")
    second = _commit(repository, "copy", base + timedelta(days=1))
    history = scan_first_parent_history(repository, second)
    forced_changes = {
        first: (
            PathChange("A", ("pyproject.toml",)),
            PathChange("A", ("requirements.txt",)),
        ),
        second: (PathChange("C100", ("requirements.txt", "requirements-copy.txt")),),
    }
    monkeypatch.setattr(
        dependency_history,
        "path_changes_by_commit",
        lambda _history, *, pathspecs: forced_changes,
    )

    with GitBlobBatchReader(repository) as reader:
        project = scan_project_history(
            history,
            PYPI_REQUIREMENTS_SPEC,
            blob_reader=reader,
        )
        assert project.complete
        assert {occurrence.dependency_path for occurrence in project.occurrences} == {
            "requirements.txt",
            "requirements-copy.txt",
        }
        assert reader.request_count == 2


def test_binary_strict_requirements_preserves_nonqualifying_baseline(tmp_path: Path) -> None:
    repository = tmp_path / "binary-requirements"
    _initialize(repository)
    _write(repository, "pyproject.toml", "[project]\nname = 'fixture'\n")
    requirements = repository / "requirements.txt"
    requirements.write_bytes(b"alpha==1.2.3\n\xff\n")
    _commit(repository, "binary requirements", datetime(2024, 1, 1, tzinfo=UTC))
    history = scan_first_parent_history(repository, "HEAD")
    with GitBlobBatchReader(repository) as reader:
        project = scan_project_history(history, PYPI_REQUIREMENTS_SPEC, blob_reader=reader)
    assert project.complete
    assert not project.errors
    assert not project.occurrences


def test_first_parent_proxy_uses_merge_incorporation_state(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    _initialize(repository)
    base = datetime(2023, 1, 1, tzinfo=UTC)
    _write(repository, "package.json")
    _commit(repository, "root", base)
    _git(repository, "checkout", "-b", "feature")
    _write(repository, ".github/workflows/sbom.yml", "name: sbom\n")
    feature_sha = _commit(repository, "side branch signal", base + timedelta(days=1))
    _git(repository, "checkout", "main")
    _commit(repository, "main work", base + timedelta(days=2))
    merge_environment = os.environ.copy()
    merge_time = (base + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merge_environment.update({"GIT_AUTHOR_DATE": merge_time, "GIT_COMMITTER_DATE": merge_time})
    _git(
        repository,
        "merge",
        "--no-ff",
        "feature",
        "-m",
        "merge signal",
        environment=merge_environment,
    )

    history = scan_first_parent_history(repository, "HEAD")
    proxy = find_introduction_proxy(
        history,
        lambda state: path_exists(history, state.sha, ".github/workflows/sbom.yml"),
    )
    assert history.complete
    assert feature_sha not in {state.sha for state in history.states}
    assert proxy.classification is EvidenceClassification.POSITIVE
    assert proxy.commit is not None
    assert proxy.commit.sha == _git(repository, "rev-parse", "HEAD")


def test_complete_scan_has_no_100_commit_cap_and_finds_deleted_root_path(tmp_path: Path) -> None:
    repository = tmp_path / "long"
    _initialize(repository)
    base = datetime(2020, 1, 1, tzinfo=UTC)
    _write(repository, "package.json")
    _write(repository, "package-lock.json")
    _commit(repository, "root lock", base)
    (repository / "package-lock.json").unlink()
    for index in range(1, 105):
        _write(repository, "counter.txt", f"{index}\n")
        _commit(repository, f"commit {index}", base + timedelta(days=index))

    history = scan_first_parent_history(repository, "HEAD")
    project = scan_project_history(history, NPM_SPEC)
    result = assess_dependency_evidence(
        project,
        proxy_at=base + timedelta(days=90),
        window_months=2,
        mode=DependencyEvidenceMode.BENCHMARK_PRE_WINDOW,
    )
    assert len(history.states) == 105
    assert history.complete and project.complete
    assert result.classification is EvidenceClassification.POSITIVE
    assert result.pre_occurrence is not None
    assert result.pre_occurrence.dependency_path == "package-lock.json"


def test_nested_colocation_and_modes_are_distinct(tmp_path: Path) -> None:
    repository = tmp_path / "nested"
    _initialize(repository)
    base = datetime(2021, 1, 1, tzinfo=UTC)
    _write(repository, "packages/a/package.json")
    _write(repository, "packages/a/package-lock.json")
    _write(repository, "package-lock.json")  # no root manifest: must not qualify
    _commit(repository, "nested pre evidence", base)
    (repository / "packages/a/package-lock.json").unlink()
    _commit(repository, "lock removed", base + timedelta(days=35))
    _commit(repository, "post state", base + timedelta(days=100))

    history = scan_first_parent_history(repository, "HEAD")
    project = scan_project_history(history, NPM_SPEC)
    benchmark = assess_dependency_evidence(
        project,
        proxy_at=base + timedelta(days=65),
        window_months=1,
        mode=DependencyEvidenceMode.BENCHMARK_PRE_WINDOW,
    )
    revised = assess_dependency_evidence(
        project,
        proxy_at=base + timedelta(days=65),
        window_months=1,
        mode=DependencyEvidenceMode.REVISED_TWO_SIDED,
    )
    temporal = assess_temporal_observability(
        history,
        proxy_at=base + timedelta(days=65),
        project_relevant_states=project.project_relevant_states,
        window_months=1,
        project_history_complete=project.complete,
    )
    assert benchmark.classification is EvidenceClassification.POSITIVE
    assert benchmark.pre_occurrence is not None
    assert benchmark.pre_occurrence.project_directory == "packages/a"
    assert revised.classification is EvidenceClassification.NEGATIVE
    assert temporal.classification is EvidenceClassification.POSITIVE


def test_rename_diagnostic_does_not_supply_material_evidence(tmp_path: Path) -> None:
    repository = tmp_path / "rename"
    _initialize(repository)
    base = datetime(2022, 1, 1, tzinfo=UTC)
    _write(repository, "old/package.json")
    _write(repository, "old/package-lock.json", '{"lockfileVersion": 3}\n')
    _commit(repository, "old project", base)
    (repository / "new").mkdir()
    _git(repository, "mv", "old/package-lock.json", "new/package-lock.json")
    shutil.rmtree(repository / "old")
    _commit(repository, "move lock without manifest", base + timedelta(days=40))

    history = scan_first_parent_history(repository, "HEAD")
    project = scan_project_history(history, NPM_SPEC)
    diagnostics = collect_lineage_diagnostics(history)
    revised = assess_dependency_evidence(
        project,
        proxy_at=base + timedelta(days=20),
        window_months=1,
        mode=DependencyEvidenceMode.REVISED_TWO_SIDED,
    )
    assert diagnostics.complete
    assert any(event.destination_path == "new/package-lock.json" for event in diagnostics.events)
    assert revised.classification is EvidenceClassification.NEGATIVE
    assert revised.post_occurrence is None


def test_shallow_history_forces_indeterminate(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _initialize(source)
    base = datetime(2020, 1, 1, tzinfo=UTC)
    _write(source, "package.json")
    _write(source, "package-lock.json")
    _commit(source, "one", base)
    _commit(source, "two", base + timedelta(days=1))
    clone = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", source.as_uri(), str(clone)],
        check=True,
        capture_output=True,
        text=True,
    )

    history = scan_first_parent_history(clone, "HEAD")
    project = scan_project_history(history, NPM_SPEC)
    result = assess_dependency_evidence(
        project,
        proxy_at=base + timedelta(days=30),
        window_months=1,
        mode=DependencyEvidenceMode.BENCHMARK_PRE_WINDOW,
    )
    assert not history.complete
    assert result.classification is EvidenceClassification.INDETERMINATE


def test_methodology_path_specs_and_strict_requirements_are_exact() -> None:
    specs = load_ecosystem_path_specs(Path("configs/revision_v1/methodology.yaml"))
    assert set(specs) == {"npm", "Maven", "PyPI"}
    assert specs["Maven"].resolved_families == ()
    assert specs["PyPI"].dependency_family("nested/requirements-prod.txt") == (
        "strict_pinned_requirements"
    )
    assert strict_requirements_are_resolved(b"alpha==1.2.3\nbeta===2.0\n")
    assert strict_requirements_are_resolved(
        b"pkg @ git+https://example.invalid/pkg.git@0123456789abcdef0123456789abcdef01234567\n"
    )
    assert not strict_requirements_are_resolved(b"alpha>=1.2\n")
    assert not strict_requirements_are_resolved(b"alpha==1.2; python_version > '3.10'\n")
    assert not strict_requirements_are_resolved(b"-r common.txt\n")
    assert not strict_requirements_are_resolved(b"# comments only\n")


def test_history_uses_requirements_content_not_filename_alone(tmp_path: Path) -> None:
    repository = tmp_path / "requirements"
    _initialize(repository)
    base = datetime(2021, 1, 1, tzinfo=UTC)
    _write(repository, "pyproject.toml", "[project]\nname='fixture'\n")
    _write(repository, "requirements.txt", "alpha>=1\n")
    loose_sha = _commit(repository, "range", base)
    _write(repository, "requirements.txt", "alpha==1.2.3\n")
    exact_sha = _commit(repository, "pin", base + timedelta(days=1))

    history = scan_first_parent_history(repository, "HEAD")
    project = scan_project_history(history, PYPI_REQUIREMENTS_SPEC)
    assert project.complete
    assert {row.state.sha for row in project.occurrences} == {exact_sha}
    assert loose_sha not in {row.state.sha for row in project.occurrences}
    optimized = tuple(
        (
            occurrence.state.sha,
            occurrence.manifest_path,
            occurrence.dependency_path,
            occurrence.dependency_family,
        )
        for occurrence in project.occurrences
    )
    assert optimized == _naive_dependency_projection(history, PYPI_REQUIREMENTS_SPEC)
