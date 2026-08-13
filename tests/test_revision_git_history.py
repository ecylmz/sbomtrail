from __future__ import annotations

import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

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
    load_ecosystem_path_specs,
    strict_requirements_are_resolved,
)

NPM_SPEC = EcosystemPathSpec(
    ecosystem="npm",
    manifest_basenames=("package.json",),
    resolved_families=(PathFamily("npm", ("package-lock.json",)),),
)
PYPI_REQUIREMENTS_SPEC = EcosystemPathSpec(
    ecosystem="PyPI",
    manifest_basenames=("pyproject.toml",),
    resolved_families=(
        PathFamily("strict_pinned_requirements", patterns=("requirements*.txt",)),
    ),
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


def test_utc_calendar_month_shift_clamps_month_end() -> None:
    value = datetime(2024, 3, 31, 23, 30, tzinfo=UTC)
    assert shift_utc_calendar_months(value, -1) == datetime(2024, 2, 29, 23, 30, tzinfo=UTC)
    assert shift_utc_calendar_months(value, 10) == datetime(2025, 1, 31, 23, 30, tzinfo=UTC)
    with pytest.raises(ValueError, match="timezone-aware"):
        shift_utc_calendar_months(value.replace(tzinfo=None), 1)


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
