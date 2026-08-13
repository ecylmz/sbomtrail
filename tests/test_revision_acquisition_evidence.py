from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import polars as pl
import pytest

from sbomtrail.io import sha256_file
from sbomtrail.revision.acquisition_evidence import (
    AcquisitionEvidenceError,
    materialize_acquisition_evidence,
)
from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    ACQUISITION_SOURCE_BUNDLE_PATHS,
    GENERATOR_REPOSITORY_ROLE,
    PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS,
    PUBLIC_MIRROR_REPOSITORY_ROLE,
    CodeProvenance,
    capture_code_provenance,
    load_local_git_contract,
    node_cache_key,
)

_METHODOLOGY = Path("configs/revision_v1/methodology.yaml")


def _git(*arguments: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _generator_fixture(tmp_path: Path) -> tuple[Path, CodeProvenance, CodeProvenance]:
    root = tmp_path / "generator"
    _git("init", "--initial-branch=main", str(root))
    for relative in PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        content = (
            _METHODOLOGY.read_bytes()
            if relative == str(_METHODOLOGY)
            else f"# {relative}\n".encode()
        )
        path.write_bytes(content)
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.test",
        }
    )
    _git("add", *PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS, cwd=root, env=environment)
    _git("commit", "-m", "freeze acquisition sources", cwd=root, env=environment)
    acquisition = capture_code_provenance(root, ACQUISITION_SOURCE_BUNDLE_PATHS)
    materializer = capture_code_provenance(root, PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS)
    return root, acquisition, materializer


def _write_json(path: Path, value: object) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def _build_run(
    tmp_path: Path,
) -> tuple[Path, Path, Path, Path, CodeProvenance]:
    generator_root, acquisition_provenance, materializer_provenance = _generator_fixture(tmp_path)
    snapshot = tmp_path / "repository_snapshot.parquet"
    pl.DataFrame(
        [
            {
                "state": "ELIGIBLE",
                "github_node_id": "R_NODE_A",
                "canonical_repository": "owner/a",
                "default_branch": "main",
                "pinned_default_tip_sha": "a" * 40,
            },
            {
                "state": "ELIGIBLE",
                "github_node_id": "R_NODE_B",
                "canonical_repository": "owner/b",
                "default_branch": "trunk",
                "pinned_default_tip_sha": "b" * 40,
            },
            {
                "state": "INDETERMINATE",
                "github_node_id": None,
                "canonical_repository": None,
                "default_branch": None,
                "pinned_default_tip_sha": None,
            },
        ]
    ).write_parquet(snapshot)
    source_sha = sha256_file(snapshot)
    contract = load_local_git_contract(_METHODOLOGY)
    cache = tmp_path / "cache"
    run_id = "finished-run"
    entries: list[dict[str, str]] = []
    states: list[str] = []
    failures: list[str] = []
    cases = (
        ("R_NODE_A", "owner/a", "main", "a" * 40, "COMPLETE", None),
        ("R_NODE_B", "owner/b", "trunk", "b" * 40, "INDETERMINATE", "FETCH_FAILED"),
    )
    for node, canonical, branch, tip, state, failure in cases:
        key = node_cache_key(node)
        pinned_ref = f"refs/sbomtrail/pinned/{tip}"
        relative = f"runs/{run_id}/manifests/{key}-{tip}.json"
        complete = state == "COMPLETE"
        checks = {
            "pinned_tip_resolves": complete,
            "is_shallow_repository_is_false": complete,
            "complete_default_tip_ancestry_rev_list": complete,
            "every_scientifically_examined_tree_and_blob_resolves": complete,
            "git_fsck_connectivity_only_passes": complete,
        }
        manifest: dict[str, Any] = {
            "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
            "run_id": run_id,
            "methodology_sha256": contract.methodology_sha256,
            "access_profile": contract.access_profile,
            "source_snapshot_sha256": source_sha,
            "code_provenance": acquisition_provenance.payload(),
            "github_node_id": node,
            "canonical_repository": canonical,
            "default_branch": branch,
            "remote_url": f"https://github.com/{canonical}.git",
            "pinned_default_tip_sha": tip,
            "pinned_ref": pinned_ref,
            "cache_key": key,
            "cache_key_basis": "github_node_id",
            "repository_path": f"repositories/{key}.git",
            "state": state,
            "failure_reason": failure,
            "failure_detail": "secret-user@example.test /Users/private/research",
            "resolved_tip": tip if complete else None,
            "ancestry_commit_count": 3 if complete else 0,
            "ancestry_sha256": "c" * 64 if complete else None,
            "checks": checks,
            "started_at": "2026-08-13T09:00:00+00:00",
            "completed_at": "2026-08-13T09:01:00+00:00",
            "examined_objects": [{"oid": "d" * 40, "object_type": "commit"}],
        }
        manifest_path = cache / relative
        (cache / "repositories" / f"{key}.git").mkdir(parents=True)
        manifest_sha = _write_json(manifest_path, manifest)
        checkpoint = {
            "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
            "run_id": run_id,
            "methodology_sha256": contract.methodology_sha256,
            "access_profile": contract.access_profile,
            "source_snapshot_sha256": source_sha,
            "code_provenance": acquisition_provenance.payload(),
            "github_node_id": node,
            "pinned_default_tip_sha": tip,
            "manifest_path": relative,
            "manifest_sha256": manifest_sha,
            "state": state,
        }
        _write_json(
            cache / "runs" / run_id / "checkpoints" / f"{key}-{tip}.json",
            checkpoint,
        )
        entries.append(
            {
                "cache_key": key,
                "pinned_ref": pinned_ref,
                "manifest_path": relative,
                "manifest_sha256": manifest_sha,
            }
        )
        states.append(state)
        if failure:
            failures.append(failure)
    summary = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_sha,
        "code_provenance": acquisition_provenance.payload(),
        "repository_count": 2,
        "state_counts": {"COMPLETE": 1, "INDETERMINATE": 1},
        "failure_counts": {"FETCH_FAILED": 1},
        "manifests": entries,
    }
    summary_path = cache / "runs" / run_id / "summary.json"
    _write_json(summary_path, summary)
    return snapshot, cache, summary_path, generator_root, materializer_provenance


def _materialize(
    snapshot: Path,
    cache: Path,
    summary: Path,
    output: Path,
    generator_root: Path,
    materializer_provenance: CodeProvenance,
) -> dict[str, str]:
    return materialize_acquisition_evidence(
        repository_snapshot_path=snapshot,
        methodology_path=_METHODOLOGY,
        cache_root=cache,
        summary_path=summary,
        output_directory=output,
        generator_repository_root=generator_root,
        materializer_code_provenance=materializer_provenance,
    )


def test_complete_run_materializes_states_checks_and_failure_without_negative_coercion(
    tmp_path: Path,
) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    output = tmp_path / "public"
    hashes = _materialize(snapshot, cache, summary, output, generator_root, materializer)
    frame = pl.read_parquet(output / "git_acquisition_evidence.parquet")
    assert frame["state"].to_list() == ["COMPLETE", "INDETERMINATE"]
    assert frame["failure_reason"].to_list() == [None, "FETCH_FAILED"]
    assert frame["ancestry_commit_count"].to_list() == [3, 0]
    assert frame["check_complete_ancestry"].to_list() == [True, False]
    code_commit = materializer.generator_code_commit
    assert frame["generator_code_commit"].to_list() == [code_commit, code_commit]
    assert frame["generator_repository_role"].to_list() == [
        GENERATOR_REPOSITORY_ROLE,
        GENERATOR_REPOSITORY_ROLE,
    ]
    assert frame["public_mirror_repository_role"].to_list() == [
        PUBLIC_MIRROR_REPOSITORY_ROLE,
        PUBLIC_MIRROR_REPOSITORY_ROLE,
    ]
    assert frame["public_mirror_revision"].to_list() == [None, None]
    content_manifest = json.loads((output / "git_acquisition_evidence.manifest.json").read_text())
    assert content_manifest["state_counts"] == {"COMPLETE": 1, "INDETERMINATE": 1}
    assert content_manifest["failure_counts"] == {"FETCH_FAILED": 1}
    assert content_manifest["acquisition_code_provenance"]["generator_code_commit"] == code_commit
    assert content_manifest["materializer_code_provenance"]["generator_code_commit"] == code_commit
    assert set(hashes) == {
        "git_acquisition_evidence.parquet",
        "git_acquisition_evidence.manifest.json",
    }


def test_partial_run_is_rejected(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    value = json.loads(summary.read_text())
    value["manifests"] = value["manifests"][:1]
    _write_json(summary, value)
    with pytest.raises(AcquisitionEvidenceError, match="cover every eligible"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public",
            generator_root,
            materializer,
        )


def test_tampered_manifest_hash_is_rejected(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    entry = json.loads(summary.read_text())["manifests"][0]
    path = cache / entry["manifest_path"]
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(AcquisitionEvidenceError, match="does not match run summary"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public",
            generator_root,
            materializer,
        )


def test_pre_hardening_schema_is_rejected_as_diagnostic_only(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    value = json.loads(summary.read_text())
    value["schema_version"] = 1
    del value["code_provenance"]
    value["code_commit"] = materializer.generator_code_commit
    _write_json(summary, value)
    with pytest.raises(AcquisitionEvidenceError, match="diagnostic_only_pre_hardening"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public",
            generator_root,
            materializer,
        )


def test_authenticated_remote_is_rejected_under_public_access_profile(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    summary_value = json.loads(summary.read_text())
    entry = summary_value["manifests"][0]
    manifest_path = cache / entry["manifest_path"]
    manifest = json.loads(manifest_path.read_text())
    manifest["remote_url"] = "https://token@github.com/owner/a.git"
    manifest_sha = _write_json(manifest_path, manifest)
    entry["manifest_sha256"] = manifest_sha
    checkpoint_path = (
        cache
        / "runs"
        / summary_value["run_id"]
        / "checkpoints"
        / f"{entry['cache_key']}-{'a' * 40}.json"
    )
    checkpoint = json.loads(checkpoint_path.read_text())
    checkpoint["manifest_sha256"] = manifest_sha
    _write_json(checkpoint_path, checkpoint)
    _write_json(summary, summary_value)
    with pytest.raises(AcquisitionEvidenceError, match="public_unauthenticated_only"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public",
            generator_root,
            materializer,
        )


def test_manifest_location_and_repository_symlink_are_rejected(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    summary_value = json.loads(summary.read_text())
    entry = summary_value["manifests"][0]
    original = cache / entry["manifest_path"]
    alternate = cache / "alternate-manifest.json"
    alternate.write_bytes(original.read_bytes())
    entry["manifest_path"] = "alternate-manifest.json"
    tip = "a" * 40
    checkpoint_path = (
        cache
        / "runs"
        / summary_value["run_id"]
        / "checkpoints"
        / f"{entry['cache_key']}-{tip}.json"
    )
    checkpoint = json.loads(checkpoint_path.read_text())
    checkpoint["manifest_path"] = "alternate-manifest.json"
    _write_json(checkpoint_path, checkpoint)
    _write_json(summary, summary_value)
    with pytest.raises(AcquisitionEvidenceError, match="manifest path differs"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public-location",
            generator_root,
            materializer,
        )

    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path / "symlink-case")
    key = node_cache_key("R_NODE_A")
    repository = cache / "repositories" / f"{key}.git"
    repository.rmdir()
    outside = tmp_path / "outside-repository"
    outside.mkdir()
    repository.symlink_to(outside, target_is_directory=True)
    with pytest.raises(AcquisitionEvidenceError, match="symlink"):
        _materialize(
            snapshot,
            cache,
            summary,
            tmp_path / "public-symlink",
            generator_root,
            materializer,
        )


def test_release_minimizes_credentials_local_paths_timestamps_and_personal_data(
    tmp_path: Path,
) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    output = tmp_path / "public"
    _materialize(snapshot, cache, summary, output, generator_root, materializer)
    frame = pl.read_parquet(output / "git_acquisition_evidence.parquet")
    assert not {
        "remote_url",
        "repository_path",
        "failure_detail",
        "started_at",
        "completed_at",
        "examined_objects",
        "run_id",
        "manifest_path",
    } & set(frame.columns)
    released = b"".join(path.read_bytes() for path in output.iterdir())
    assert b"/Users/private" not in released
    assert b"secret-user@example.test" not in released
    assert b"2026-08-13T09:00:00" not in released
    assert b"https://github.com" not in released


def test_materialization_replay_is_byte_deterministic(tmp_path: Path) -> None:
    snapshot, cache, summary, generator_root, materializer = _build_run(tmp_path)
    first = tmp_path / "first"
    second = tmp_path / "second"
    first_hashes = _materialize(snapshot, cache, summary, first, generator_root, materializer)
    second_hashes = _materialize(snapshot, cache, summary, second, generator_root, materializer)
    assert first_hashes == second_hashes
    assert (first / "git_acquisition_evidence.parquet").read_bytes() == (
        second / "git_acquisition_evidence.parquet"
    ).read_bytes()
    assert (first / "git_acquisition_evidence.manifest.json").read_bytes() == (
        second / "git_acquisition_evidence.manifest.json"
    ).read_bytes()
