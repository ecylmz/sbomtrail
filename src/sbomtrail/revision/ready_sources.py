"""Versioned ready-source verification and high-recall identity materialization."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import duckdb
import yaml


class SourceArtifactError(ValueError):
    """Raised when a configured source artifact is absent or has drifted."""


@dataclass(frozen=True)
class VerifiedArtifact:
    source_id: str
    artifact_id: str
    path: Path
    sha256: str
    size_bytes: int


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_source_artifacts(
    registry_path: Path,
    repository_root: Path,
    *,
    source_ids: set[str],
) -> tuple[VerifiedArtifact, ...]:
    """Verify every locally required artifact against ``data_sources.yaml``."""

    loaded = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict) or loaded.get("schema_version") != 1:
        raise SourceArtifactError("unsupported data-source registry")
    sources = loaded.get("sources")
    if not isinstance(sources, list):
        raise SourceArtifactError("source registry lacks sources")
    verified: list[VerifiedArtifact] = []
    found: set[str] = set()
    for source in sources:
        if not isinstance(source, dict) or source.get("id") not in source_ids:
            continue
        source_id = str(source["id"])
        found.add(source_id)
        local_root = repository_root / str(source["local_path"])
        artifacts = source.get("artifacts")
        if not isinstance(artifacts, list):
            raise SourceArtifactError(f"{source_id} lacks artifacts")
        for artifact in artifacts:
            if not isinstance(artifact, dict) or artifact.get("acquire") is False:
                continue
            expected = artifact.get("expected_sha256")
            local_name = artifact.get("local_name")
            if not isinstance(expected, str) or not isinstance(local_name, str):
                raise SourceArtifactError(f"{source_id} artifact lacks hash or local name")
            path = local_root / local_name
            if not path.is_file():
                raise SourceArtifactError(f"missing source artifact: {path}")
            actual = _sha256(path)
            if actual != expected:
                raise SourceArtifactError(f"source artifact hash mismatch: {path}")
            size = path.stat().st_size
            expected_size = artifact.get("expected_size_bytes")
            if isinstance(expected_size, int) and size != expected_size:
                raise SourceArtifactError(f"source artifact size mismatch: {path}")
            verified.append(
                VerifiedArtifact(source_id, str(artifact["id"]), path, actual, size)
            )
    missing = source_ids - found
    if missing:
        raise SourceArtifactError(f"unknown source IDs: {sorted(missing)}")
    return tuple(sorted(verified, key=lambda row: (row.source_id, row.artifact_id)))


def _sql_literal(path: Path) -> str:
    return "'" + str(path.resolve()).replace("'", "''") + "'"


def materialize_wild_github_memberships(origins_path: Path, output_path: Path) -> None:
    """Stream every parseable GitHub origin to deterministic Parquet.

    Scores, dates, filename tokens, content top-k, and repository top-k do not
    filter this primary recall table. Repeated SWHID-origin memberships are
    deduplicated only when byte-identical.
    """

    if output_path.exists():
        raise FileExistsError(f"refusing to overwrite frozen output: {output_path}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    input_sql = _sql_literal(origins_path)
    output_sql = _sql_literal(output_path)
    connection = duckdb.connect()
    try:
        connection.execute("PRAGMA threads=4")
        connection.execute("PRAGMA preserve_insertion_order=false")
        connection.execute(
            f"""
            COPY (
              WITH parsed AS (
                SELECT
                  swhid AS source_record_id,
                  origin_url AS raw_repository_reference,
                  lower(regexp_replace(
                    regexp_extract(
                      origin_url,
                      '^https?://(?:www\\.)?github\\.com/([^/]+/[^/?#]+)',
                      1
                    ),
                    '\\.git$',
                    ''
                  )) AS requested_identity
                FROM read_csv(
                  {input_sql},
                  columns={{'swhid':'VARCHAR','origin_url':'VARCHAR'}},
                  header=true,
                  compression='auto',
                  strict_mode=false,
                  null_padding=true
                )
                WHERE regexp_matches(
                  origin_url,
                  '^https?://(?:www\\.)?github\\.com/[^/]+/[^/?#]+'
                )
              )
              SELECT DISTINCT
                'wild-sboms' AS recall_source,
                'ready_dataset_identity' AS recall_channel,
                source_record_id,
                raw_repository_reference,
                requested_identity
              FROM parsed
              WHERE requested_identity <> ''
              ORDER BY requested_identity, source_record_id, raw_repository_reference
            ) TO {output_sql} (FORMAT PARQUET, COMPRESSION ZSTD)
            """
        )
    finally:
        connection.close()
