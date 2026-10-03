from __future__ import annotations

import json
from pathlib import Path

import httpx
import polars as pl
import pytest

from sbomtrail.scope_audit import (
    GitHubCacheClient,
    classify_repository_paths,
    detect_generation_signals,
    project_relevant_path,
    relevant_repository_paths,
    scope_gate_results,
)


def test_classify_repository_paths_preserves_ecosystem_specific_locks() -> None:
    result = classify_repository_paths(
        [
            "package.json",
            "package-lock.json",
            "services/api/pom.xml",
            "python/pyproject.toml",
            "python/poetry.lock",
        ]
    )
    assert result["npm"]["resolved_locks"] == ["package-lock.json"]
    assert result["Maven"]["manifests"] == ["services/api/pom.xml"]
    assert result["Maven"]["resolved_locks"] == []
    assert result["PyPI"]["resolved_locks"] == ["python/poetry.lock"]


def test_generation_signals_are_deterministic_and_specific() -> None:
    workflow = """
    steps:
      - uses: anchore/sbom-action@v0
      - run: syft packages dir:. -o cyclonedx-json
    """
    assert detect_generation_signals(workflow) == [
        "anchore-sbom-action",
        "syft-generation",
    ]
    assert detect_generation_signals("uses: actions/checkout@v4") == []


def test_relevant_paths_exclude_unapproved_tree_entries() -> None:
    payload = {
        "tree": [
            {"path": "package.json", "type": "blob", "sha": "a", "size": 10},
            {
                "path": ".github/workflows/release.yml",
                "type": "blob",
                "sha": "b",
                "size": 20,
            },
            {"path": "src/private.py", "type": "blob", "sha": "c", "size": 30},
            {"path": "docs", "type": "tree", "sha": "d"},
        ]
    }
    assert [row["path"] for row in relevant_repository_paths(payload)] == [
        ".github/workflows/release.yml",
        "package.json",
    ]


def test_project_relevance_excludes_fixture_and_docs_manifests() -> None:
    assert project_relevant_path("package.json") is True
    assert project_relevant_path("packages/app/package.json") is True
    assert project_relevant_path("tests/fixtures/app/package.json") is False
    assert project_relevant_path("website/package-lock.json") is False


def test_lockfile_must_share_a_directory_with_a_manifest() -> None:
    result = classify_repository_paths(
        [
            "package.json",
            "package-lock.json",
            "packages/app/package.json",
            "packages/other/package-lock.json",
        ]
    )
    assert result["npm"]["resolved_locks"] == ["package-lock.json"]


def test_cached_github_error_remains_an_error(tmp_path: Path) -> None:
    client = GitHubCacheClient(tmp_path, token="test")
    url = "https://api.github.com/repos/missing/repository"
    client._cache_path(url).write_text(
        json.dumps(
            {
                "status_code": 404,
                "payload": {"message": "Not Found"},
                "response_headers": {},
            }
        ),
        encoding="utf-8",
    )
    try:
        with pytest.raises(httpx.HTTPStatusError, match="Not Found"):
            client.get_json(url)
    finally:
        client.close()


def test_scope_gate_results_apply_frozen_thresholds() -> None:
    values = {
        "high_probability_generation_candidate_count": 100.0,
        "plausible_pre_post_candidate_count": 60.0,
        "github_identity_recovery_rate": 0.90,
        "osv_fixed_version_coverage": 0.70,
        "ghad_fixed_version_coverage": 0.70,
        "potential_control_pool_count": 500.0,
        "potential_control_to_candidate_ratio": 5.0,
        "parser_complexity_score": 3.0,
        "historical_resolved_lock_coverage": 0.80,
    }
    rows = [
        {"ecosystem": ecosystem, "metric": metric, "value": value}
        for ecosystem in ("npm", "Maven", "PyPI")
        for metric, value in values.items()
    ]
    frame = pl.DataFrame(rows)
    assert all(scope_gate_results(frame)["npm"].values())

    failed = frame.with_columns(
        pl.when((pl.col("ecosystem") == "npm") & (pl.col("metric") == "osv_fixed_version_coverage"))
        .then(pl.lit(0.699))
        .otherwise(pl.col("value"))
        .alias("value")
    )
    assert scope_gate_results(failed)["npm"]["fixed_osv"] is False
