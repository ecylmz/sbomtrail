from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq  # type: ignore[import-untyped]
import pytest
import yaml

from sbomtrail.io import sha256_file
from sbomtrail.revision.advisory_outputs import (
    AdvisoryArchive,
    AdvisorySourceError,
    build_advisory_output_bundle,
    iter_verified_advisory_records,
    load_frozen_advisory_archives,
    verify_frozen_archive,
    write_advisory_outputs,
)

ROOT = Path(__file__).resolve().parents[1]


def _record(
    identifier: str,
    *,
    ecosystem: str,
    package: str,
    aliases: list[str] | None = None,
    versions: list[str] | None = None,
    events: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "id": identifier,
        "aliases": aliases or [],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": package},
                "ranges": [] if events is None else [{"type": "SEMVER", "events": events}],
                "versions": versions or [],
            }
        ],
    }


def _write_zip(path: Path, members: dict[str, dict[str, Any]]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in members.items():
            archive.writestr(name, json.dumps(value, sort_keys=True))


def _write_tar(path: Path, members: dict[str, dict[str, Any]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, value in members.items():
            payload = json.dumps(value, sort_keys=True).encode()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))


def _frozen_fixture(tmp_path: Path) -> Path:
    osv_dir = tmp_path / "osv"
    ghad_dir = tmp_path / "ghad"
    osv_dir.mkdir()
    ghad_dir.mkdir()
    files = {
        "npm": osv_dir / "npm.zip",
        "maven": osv_dir / "maven.zip",
        "pypi": osv_dir / "pypi.zip",
    }
    _write_zip(
        files["npm"],
        {
            "OSV-1.json": _record(
                "OSV-1",
                ecosystem="npm",
                package="Alpha",
                aliases=["CVE-1"],
                versions=["1.0.0"],
            )
        },
    )
    _write_zip(
        files["maven"],
        {"OSV-2.json": _record("OSV-2", ecosystem="Maven", package="g:a")},
    )
    _write_zip(
        files["pypi"],
        {"OSV-3.json": _record("OSV-3", ecosystem="PyPI", package="Some_Package")},
    )
    ghad = ghad_dir / "ghad.tar.gz"
    _write_tar(
        ghad,
        {
            "snapshot/advisories/github-reviewed/2026/01/GHSA-1.json": _record(
                "GHSA-1",
                ecosystem="npm",
                package="alpha",
                aliases=["CVE-1"],
                events=[{"introduced": "0"}, {"fixed": "1.1.0"}],
            ),
            "snapshot/advisories/unreviewed/2026/01/GHSA-2.json": _record(
                "GHSA-2", ecosystem="PyPI", package="other"
            ),
        },
    )
    artifacts = [
        {
            "id": artifact_id,
            "local_name": file.name,
            "expected_size_bytes": file.stat().st_size,
            "expected_sha256": sha256_file(file),
        }
        for artifact_id, file in files.items()
    ]
    config = {
        "schema_version": 1,
        "sources": [
            {"id": "osv-bulk", "local_path": str(osv_dir), "artifacts": artifacts},
            {
                "id": "github-advisory-database",
                "local_path": str(ghad_dir),
                "artifacts": [
                    {
                        "id": "repository-snapshot",
                        "local_name": ghad.name,
                        "expected_size_bytes": ghad.stat().st_size,
                        "expected_sha256": sha256_file(ghad),
                    }
                ],
            },
        ],
    }
    config_path = tmp_path / "data_sources.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return config_path


def test_frozen_archives_build_complete_bundle_and_deterministic_outputs(tmp_path: Path) -> None:
    config_path = _frozen_fixture(tmp_path)
    archives = load_frozen_advisory_archives(config_path)
    assert [(item.source, item.artifact_id) for item in archives] == [
        ("osv-bulk", "npm"),
        ("osv-bulk", "maven"),
        ("osv-bulk", "pypi"),
        ("github-advisory-database", "repository-snapshot"),
    ]
    bundle = build_advisory_output_bundle(archives)
    assert len(bundle.entries) == 5
    ghad_summary = next(row for row in bundle.summaries if row.source == "github-advisory-database")
    assert (ghad_summary.reviewed_records, ghad_summary.unreviewed_records) == (1, 1)
    assert ghad_summary.package_less_affected_entries_skipped == 0
    assert any(row.normalized_package_name == "alpha" for row in bundle.discrepancies)
    reversed_bundle = build_advisory_output_bundle(tuple(reversed(archives)))
    assert reversed_bundle == bundle

    kwargs = {
        "bundle": bundle,
        "run_id": "synthetic-frozen-advisory",
        "code_commit": "8124d3c",
        "data_sources_config": config_path,
        "methodology_config": ROOT / "configs/revision_v1/methodology.yaml",
        "ledger_config": ROOT / "configs/revision_v1/evidence_ledger.yaml",
    }
    first = write_advisory_outputs(destination=tmp_path / "out-a", **kwargs)
    second = write_advisory_outputs(
        destination=tmp_path / "out-b",
        **{**kwargs, "bundle": reversed_bundle},
    )
    assert first == second
    assert set(first) == {
        "advisory_entries.parquet",
        "advisory_source_summary.parquet",
        "advisory_cross_source_discrepancies.parquet",
        "advisory_worked_examples.parquet",
        "manifest.json",
    }
    for parquet_path in (tmp_path / "out-a").glob("*.parquet"):
        assert not (
            {"retrieved_at_utc", "started_at", "completed_at"}
            & set(pq.read_schema(parquet_path).names)
        )
    manifest = json.loads((tmp_path / "out-a/manifest.json").read_text(encoding="utf-8"))
    assert "timestamp" not in canonical_json_for_test(manifest).lower()
    assert manifest["source_hashes"] == dict(bundle.source_hashes)


def test_hash_mismatch_is_rejected_before_archive_open(tmp_path: Path) -> None:
    config_path = _frozen_fixture(tmp_path)
    archive = load_frozen_advisory_archives(config_path)[0]
    mismatched = AdvisoryArchive(
        source=archive.source,
        artifact_id=archive.artifact_id,
        path=archive.path,
        expected_sha256="0" * 64,
        expected_size_bytes=archive.expected_size_bytes,
        archive_format=archive.archive_format,
    )
    with pytest.raises(AdvisorySourceError, match="SHA-256 mismatch"):
        verify_frozen_archive(mismatched)


def test_unsafe_member_path_is_rejected_without_extraction(tmp_path: Path) -> None:
    path = tmp_path / "unsafe.zip"
    _write_zip(path, {"../escape.json": _record("OSV-X", ecosystem="npm", package="x")})
    archive = AdvisoryArchive(
        source="osv-bulk",
        artifact_id="npm",
        path=path,
        expected_sha256=sha256_file(path),
        expected_size_bytes=path.stat().st_size,
        archive_format="zip",
    )
    with pytest.raises(AdvisorySourceError, match="unsafe archive member"):
        tuple(iter_verified_advisory_records(archive))
    assert not (tmp_path.parent / "escape.json").exists()


def test_ghad_requires_reviewed_and_unreviewed_collections(tmp_path: Path) -> None:
    config_path = _frozen_fixture(tmp_path)
    archives = list(load_frozen_advisory_archives(config_path))
    ghad = archives[-1]
    _write_tar(
        ghad.path,
        {
            "snapshot/advisories/github-reviewed/2026/01/GHSA-1.json": _record(
                "GHSA-1", ecosystem="npm", package="alpha"
            )
        },
    )
    archives[-1] = AdvisoryArchive(
        source=ghad.source,
        artifact_id=ghad.artifact_id,
        path=ghad.path,
        expected_sha256=sha256_file(ghad.path),
        expected_size_bytes=ghad.path.stat().st_size,
        archive_format=ghad.archive_format,
    )
    with pytest.raises(AdvisorySourceError, match="both github-reviewed and unreviewed"):
        build_advisory_output_bundle(archives)


def canonical_json_for_test(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))
