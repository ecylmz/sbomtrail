"""Pinned advisory archives to deterministic scientific Parquet outputs.

The production path verifies every archive against ``data_sources.yaml`` before
opening it. Archive members are read directly without filesystem extraction.
No network access, runtime timestamps, or source-correctness ranking occurs.
"""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from typing import IO, Any, Final, Literal

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.config import find_repository_root, load_yaml_mapping
from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.advisory import (
    AdvisoryDiscrepancy,
    AdvisoryPolicy,
    NormalizedAdvisoryEntry,
    WorkedExample,
    assign_source_local_alias_components,
    decompose_cross_source_discrepancies,
    load_advisory_policy,
    map_cross_source_entries,
    normalize_osv_records,
    select_worked_examples,
)
from sbomtrail.revision.evidence_ledger import (
    EvidenceLedgerContract,
    canonical_json,
    load_evidence_ledger_contract,
)

_OSV_SOURCE: Final = "osv-bulk"
_GHAD_SOURCE: Final = "github-advisory-database"
_OSV_ARTIFACTS: Final = ("npm", "maven", "pypi")
_GHAD_ARTIFACT: Final = "repository-snapshot"
_GHAD_COLLECTIONS: Final = frozenset({"github-reviewed", "unreviewed"})


class AdvisorySourceError(RuntimeError):
    """Raised when a frozen source or output violates the production contract."""


@dataclass(frozen=True)
class AdvisoryArchive:
    source: str
    artifact_id: str
    path: Path
    expected_sha256: str
    expected_size_bytes: int | None
    archive_format: Literal["zip", "tar.gz"]


@dataclass(frozen=True)
class ArchivedAdvisoryRecord:
    source: str
    artifact_id: str
    collection: str
    member_name: str
    record: Mapping[str, Any]


@dataclass(frozen=True)
class ArchiveSummary:
    source: str
    artifact_id: str
    archive_filename: str
    archive_sha256: str
    records_seen: int
    reviewed_records: int
    unreviewed_records: int
    withdrawn_records_excluded: int
    duplicate_source_records_skipped: int
    package_less_affected_entries_skipped: int
    non_target_ecosystem_affected_entries_skipped: int
    normalized_entries_before_deduplication: int
    normalized_entries: int


@dataclass(frozen=True)
class AdvisoryOutputBundle:
    entries: tuple[NormalizedAdvisoryEntry, ...]
    summaries: tuple[ArchiveSummary, ...]
    discrepancies: tuple[AdvisoryDiscrepancy, ...]
    worked_examples: tuple[WorkedExample, ...]
    source_hashes: Mapping[str, str]


def load_frozen_advisory_archives(path: Path | None = None) -> tuple[AdvisoryArchive, ...]:
    """Resolve the three frozen OSV ZIPs and frozen GHAD tarball exactly."""
    config_path = path or find_repository_root() / "data_sources.yaml"
    root = load_yaml_mapping(config_path)
    sources_raw = root.get("sources")
    if not isinstance(sources_raw, Sequence) or isinstance(sources_raw, (str, bytes)):
        raise AdvisorySourceError("data_sources.sources must be a sequence")
    sources: dict[str, Mapping[str, Any]] = {}
    for raw in sources_raw:
        source = _mapping(raw, "data source")
        source_id = _string(source.get("id"), "source.id")
        if source_id in {_OSV_SOURCE, _GHAD_SOURCE}:
            if source_id in sources:
                raise AdvisorySourceError(f"duplicate data source: {source_id}")
            sources[source_id] = source
    missing_sources = {_OSV_SOURCE, _GHAD_SOURCE} - set(sources)
    if missing_sources:
        raise AdvisorySourceError(f"missing advisory sources: {sorted(missing_sources)}")

    base = config_path.resolve().parent
    result: list[AdvisoryArchive] = []
    for source_id, required_ids in (
        (_OSV_SOURCE, _OSV_ARTIFACTS),
        (_GHAD_SOURCE, (_GHAD_ARTIFACT,)),
    ):
        source = sources[source_id]
        local_path = Path(_string(source.get("local_path"), f"{source_id}.local_path"))
        if not local_path.is_absolute():
            local_path = base / local_path
        artifacts_raw = source.get("artifacts")
        if not isinstance(artifacts_raw, Sequence) or isinstance(artifacts_raw, (str, bytes)):
            raise AdvisorySourceError(f"{source_id}.artifacts must be a sequence")
        artifacts: dict[str, Mapping[str, Any]] = {}
        for raw in artifacts_raw:
            artifact = _mapping(raw, f"{source_id}.artifact")
            artifact_id = _string(artifact.get("id"), "artifact.id")
            if artifact_id in required_ids:
                if artifact_id in artifacts:
                    raise AdvisorySourceError(f"duplicate artifact: {source_id}/{artifact_id}")
                artifacts[artifact_id] = artifact
        missing = set(required_ids) - set(artifacts)
        if missing:
            raise AdvisorySourceError(
                f"missing frozen artifacts for {source_id}: {sorted(missing)}"
            )
        for artifact_id in required_ids:
            artifact = artifacts[artifact_id]
            local_name = _string(artifact.get("local_name"), "artifact.local_name")
            expected_sha256 = _sha256(artifact.get("expected_sha256"))
            expected_size = artifact.get("expected_size_bytes")
            if expected_size is not None and (
                not isinstance(expected_size, int)
                or isinstance(expected_size, bool)
                or expected_size < 0
            ):
                raise AdvisorySourceError("artifact.expected_size_bytes must be nonnegative int")
            archive_format: Literal["zip", "tar.gz"] = (
                "zip" if source_id == _OSV_SOURCE else "tar.gz"
            )
            result.append(
                AdvisoryArchive(
                    source=source_id,
                    artifact_id=artifact_id,
                    path=local_path / local_name,
                    expected_sha256=expected_sha256,
                    expected_size_bytes=expected_size,
                    archive_format=archive_format,
                )
            )
    return tuple(result)


def verify_frozen_archive(archive: AdvisoryArchive) -> str:
    """Verify existence, optional declared size, and mandatory frozen SHA-256."""
    if not archive.path.is_file():
        raise AdvisorySourceError(f"frozen archive is missing: {archive.path}")
    actual_size = archive.path.stat().st_size
    if archive.expected_size_bytes is not None and actual_size != archive.expected_size_bytes:
        raise AdvisorySourceError(
            f"size mismatch for {archive.source}/{archive.artifact_id}: "
            f"expected {archive.expected_size_bytes}, observed {actual_size}"
        )
    actual_hash = sha256_file(archive.path)
    if actual_hash != archive.expected_sha256:
        raise AdvisorySourceError(
            f"SHA-256 mismatch for {archive.source}/{archive.artifact_id}: "
            f"expected {archive.expected_sha256}, observed {actual_hash}"
        )
    return actual_hash


def iter_verified_advisory_records(
    archive: AdvisoryArchive,
) -> Iterator[ArchivedAdvisoryRecord]:
    """Verify an archive, then stream its JSON members without extracting them."""
    verify_frozen_archive(archive)
    if archive.archive_format == "zip":
        yield from _iter_osv_zip(archive)
    elif archive.archive_format == "tar.gz":
        yield from _iter_ghad_tar(archive)
    else:  # pragma: no cover - dataclass type protects ordinary callers
        raise AdvisorySourceError(f"unsupported archive format: {archive.archive_format}")


def build_advisory_output_bundle(
    archives: Sequence[AdvisoryArchive],
    *,
    policy: AdvisoryPolicy | None = None,
) -> AdvisoryOutputBundle:
    """Normalize complete verified archives and derive source-neutral comparisons."""
    active_policy = policy or load_advisory_policy()
    _validate_archive_set(archives)
    all_entries: list[NormalizedAdvisoryEntry] = []
    summaries: list[ArchiveSummary] = []
    source_hashes: dict[str, str] = {}
    seen_source_records: dict[tuple[str, str], str] = {}
    for archive in sorted(archives, key=lambda item: (item.source, item.artifact_id)):
        archive_hash = verify_frozen_archive(archive)
        source_hashes[f"{archive.source}/{archive.artifact_id}"] = archive_hash
        records_seen = reviewed = unreviewed = withdrawn = duplicates = before_dedup = 0
        package_less = non_target = 0
        archive_entries: list[NormalizedAdvisoryEntry] = []
        for archived in _iter_verified_after_hash(archive):
            records_seen += 1
            reviewed += archived.collection == "github-reviewed"
            unreviewed += archived.collection == "unreviewed"
            withdrawn += archived.record.get("withdrawn") is not None
            source_record_id = _string(archived.record.get("id"), "advisory record.id")
            source_record_key = (archived.source, source_record_id)
            source_record_payload = canonical_json(archived.record)
            existing_payload = seen_source_records.get(source_record_key)
            if existing_payload is not None:
                if existing_payload != source_record_payload:
                    raise AdvisorySourceError(
                        "conflicting duplicate source advisory record: "
                        f"{archived.source}/{source_record_id}"
                    )
                duplicates += 1
                continue
            seen_source_records[source_record_key] = source_record_payload
            raw_package_less, raw_non_target = _affected_entry_skip_counts(
                archived.record, active_policy
            )
            package_less += raw_package_less
            non_target += raw_non_target
            normalized = normalize_osv_records(
                archived.source, (archived.record,), policy=active_policy
            )
            before_dedup += len(normalized)
            archive_entries.extend(normalized)
        if archive.source == _GHAD_SOURCE and (reviewed == 0 or unreviewed == 0):
            raise AdvisorySourceError(
                "GHAD snapshot must contain both github-reviewed and unreviewed JSON records"
            )
        deduplicated = _deduplicate_entries(archive_entries)
        all_entries.extend(deduplicated)
        summaries.append(
            ArchiveSummary(
                source=archive.source,
                artifact_id=archive.artifact_id,
                archive_filename=archive.path.name,
                archive_sha256=archive_hash,
                records_seen=records_seen,
                reviewed_records=reviewed,
                unreviewed_records=unreviewed,
                withdrawn_records_excluded=withdrawn if active_policy.exclude_withdrawn else 0,
                duplicate_source_records_skipped=duplicates,
                package_less_affected_entries_skipped=package_less,
                non_target_ecosystem_affected_entries_skipped=non_target,
                normalized_entries_before_deduplication=before_dedup,
                normalized_entries=len(deduplicated),
            )
        )
    entries = assign_source_local_alias_components(_deduplicate_entries(all_entries))
    mapped = tuple(
        sorted(
            map_cross_source_entries(entries),
            key=lambda entry: (
                entry.advisory_source,
                entry.source_advisory_id,
                entry.affected_entry_index,
                entry.advisory_entry_id,
            ),
        )
    )
    discrepancies = decompose_cross_source_discrepancies(mapped)
    return AdvisoryOutputBundle(
        entries=mapped,
        summaries=tuple(sorted(summaries, key=lambda item: (item.source, item.artifact_id))),
        discrepancies=discrepancies,
        worked_examples=select_worked_examples(discrepancies),
        source_hashes=dict(sorted(source_hashes.items())),
    )


def write_advisory_outputs(
    *,
    destination: Path,
    bundle: AdvisoryOutputBundle,
    run_id: str,
    code_commit: str,
    data_sources_config: Path,
    methodology_config: Path,
    ledger_config: Path,
    ledger_contract: EvidenceLedgerContract | None = None,
) -> dict[str, str]:
    """Write deterministic Parquets and a timestamp-free hash manifest."""
    if not run_id.strip() or not code_commit.strip():
        raise AdvisorySourceError("run_id and code_commit must be non-empty")
    contract = ledger_contract or load_evidence_ledger_contract(ledger_config)
    category_by_mapping = {
        item.mapping_id: canonical_json([category.value for category in item.categories])
        for item in bundle.discrepancies
    }
    ledger_rows = [
        {
            "run_id": run_id,
            "advisory_entry_id": entry.advisory_entry_id,
            "advisory_source": entry.advisory_source,
            "source_advisory_id": entry.source_advisory_id,
            "aliases_json": entry.aliases_json,
            "withdrawn": entry.withdrawn,
            "ecosystem": entry.ecosystem,
            "normalized_package_name": entry.normalized_package_name,
            "affected_entry_index": entry.affected_entry_index,
            "normalized_events_json": entry.normalized_events_json,
            "duplicate_signature": entry.duplicate_signature,
            "alias_component_id": entry.alias_component_id,
            "cross_source_mapping_id": entry.cross_source_mapping_id,
            "discrepancy_category": (
                category_by_mapping.get(entry.cross_source_mapping_id)
                if entry.cross_source_mapping_id is not None
                else None
            ),
        }
        for entry in bundle.entries
    ]
    frames = {
        "advisory_entries": contract.validate_rows("advisory_entry", ledger_rows),
        "advisory_source_summary": _summary_table(bundle.summaries),
        "advisory_cross_source_discrepancies": _discrepancy_table(bundle.discrepancies),
        "advisory_worked_examples": _worked_example_table(bundle.worked_examples),
    }
    hashes: dict[str, str] = {}
    for name, table in sorted(frames.items()):
        path = destination / f"{name}.parquet"
        _write_parquet(table, path)
        hashes[path.name] = sha256_file(path)
    manifest = {
        "schema_version": 1,
        "status": "COMPLETE",
        "run_id": run_id,
        "code_commit": code_commit,
        "data_sources_config_sha256": sha256_file(data_sources_config),
        "methodology_config_sha256": sha256_file(methodology_config),
        "ledger_config_sha256": sha256_file(ledger_config),
        "source_hashes": dict(sorted(bundle.source_hashes.items())),
        "outputs": hashes,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    atomic_write_text(destination / "manifest.json", manifest_text)
    return {
        **hashes,
        "manifest.json": hashlib.sha256(manifest_text.encode("utf-8")).hexdigest(),
    }


def _iter_verified_after_hash(archive: AdvisoryArchive) -> Iterator[ArchivedAdvisoryRecord]:
    if archive.archive_format == "zip":
        yield from _iter_osv_zip(archive)
    else:
        yield from _iter_ghad_tar(archive)


def _iter_osv_zip(archive: AdvisoryArchive) -> Iterator[ArchivedAdvisoryRecord]:
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(archive.path) as source:
            for member in source.infolist():
                _validate_member_name(member.filename)
                if member.is_dir() or not member.filename.lower().endswith(".json"):
                    continue
                if member.filename in seen:
                    raise AdvisorySourceError(f"duplicate ZIP member: {member.filename}")
                seen.add(member.filename)
                if member.flag_bits & 0x1:
                    raise AdvisorySourceError(f"encrypted ZIP member: {member.filename}")
                with source.open(member) as stream:
                    record = _load_json_mapping(stream, member.filename)
                yield ArchivedAdvisoryRecord(
                    source=archive.source,
                    artifact_id=archive.artifact_id,
                    collection=archive.artifact_id,
                    member_name=member.filename,
                    record=record,
                )
    except (zipfile.BadZipFile, OSError) as error:
        raise AdvisorySourceError(f"cannot read frozen ZIP {archive.path}: {error}") from error


def _iter_ghad_tar(archive: AdvisoryArchive) -> Iterator[ArchivedAdvisoryRecord]:
    seen: set[str] = set()
    try:
        with tarfile.open(archive.path, mode="r|gz") as source:
            for member in source:
                _validate_member_name(member.name)
                collection = _ghad_collection(member.name)
                if collection is None:
                    continue
                if not member.isfile():
                    raise AdvisorySourceError(
                        f"GHAD JSON member is not a regular file: {member.name}"
                    )
                if member.name in seen:
                    raise AdvisorySourceError(f"duplicate tar member: {member.name}")
                seen.add(member.name)
                stream = source.extractfile(member)
                if stream is None:
                    raise AdvisorySourceError(f"cannot stream tar member: {member.name}")
                with stream:
                    record = _load_json_mapping(stream, member.name)
                yield ArchivedAdvisoryRecord(
                    source=archive.source,
                    artifact_id=archive.artifact_id,
                    collection=collection,
                    member_name=member.name,
                    record=record,
                )
    except (tarfile.TarError, OSError) as error:
        raise AdvisorySourceError(f"cannot read frozen tarball {archive.path}: {error}") from error


def _ghad_collection(name: str) -> str | None:
    path = PurePosixPath(name)
    parts = path.parts
    try:
        index = parts.index("advisories")
    except ValueError:
        return None
    if index + 1 >= len(parts) or parts[index + 1] not in _GHAD_COLLECTIONS:
        return None
    if path.suffix.lower() != ".json":
        return None
    return parts[index + 1]


def _validate_member_name(name: str) -> None:
    if not name or "\\" in name or "\x00" in name:
        raise AdvisorySourceError(f"unsafe archive member name: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise AdvisorySourceError(f"unsafe archive member path: {name!r}")


def _load_json_mapping(stream: IO[bytes], location: str) -> Mapping[str, Any]:
    try:
        loaded = json.load(stream)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AdvisorySourceError(f"invalid JSON member {location}: {error}") from error
    return _mapping(loaded, location)


def _deduplicate_entries(
    entries: Sequence[NormalizedAdvisoryEntry],
) -> tuple[NormalizedAdvisoryEntry, ...]:
    by_id: dict[str, NormalizedAdvisoryEntry] = {}
    for entry in entries:
        normalized = replace(entry, alias_component_id="", cross_source_mapping_id=None)
        existing = by_id.get(entry.advisory_entry_id)
        if (
            existing is not None
            and replace(existing, alias_component_id="", cross_source_mapping_id=None) != normalized
        ):
            raise AdvisorySourceError(
                f"conflicting duplicate advisory entry: {entry.advisory_entry_id}"
            )
        by_id[entry.advisory_entry_id] = normalized
    return tuple(
        sorted(
            by_id.values(),
            key=lambda entry: (
                entry.advisory_source,
                entry.source_advisory_id,
                entry.affected_entry_index,
                entry.advisory_entry_id,
            ),
        )
    )


def _affected_entry_skip_counts(
    record: Mapping[str, Any], policy: AdvisoryPolicy
) -> tuple[int, int]:
    """Count source structures excluded from the target package-entry unit."""

    record_id = _string(record.get("id"), "advisory record.id")
    affected = record.get("affected", [])
    if not isinstance(affected, Sequence) or isinstance(affected, (str, bytes)):
        raise AdvisorySourceError(f"{record_id}.affected must be a sequence")
    package_less = 0
    non_target = 0
    for index, raw_entry in enumerate(affected):
        entry = _mapping(raw_entry, f"{record_id}.affected[{index}]")
        package_value = entry.get("package")
        if package_value is None:
            package_less += 1
            continue
        package = _mapping(package_value, f"{record_id}.affected[{index}].package")
        ecosystem = _string(package.get("ecosystem"), "package.ecosystem")
        _string(package.get("name"), "package.name")
        if ecosystem not in policy.ecosystems:
            non_target += 1
    return package_less, non_target


def _validate_archive_set(archives: Sequence[AdvisoryArchive]) -> None:
    observed = {(archive.source, archive.artifact_id) for archive in archives}
    required = {
        *{(_OSV_SOURCE, artifact) for artifact in _OSV_ARTIFACTS},
        (_GHAD_SOURCE, _GHAD_ARTIFACT),
    }
    if len(observed) != len(archives) or observed != required:
        raise AdvisorySourceError(
            "archive set must equal frozen advisory inputs; "
            f"missing={sorted(required - observed)}, "
            f"extra={sorted(observed - required)}"
        )


def _summary_table(rows: Sequence[ArchiveSummary]) -> pa.Table:
    schema = pa.schema(
        [
            pa.field("source", pa.string(), nullable=False),
            pa.field("artifact_id", pa.string(), nullable=False),
            pa.field("archive_filename", pa.string(), nullable=False),
            pa.field("archive_sha256", pa.string(), nullable=False),
            pa.field("records_seen", pa.int64(), nullable=False),
            pa.field("reviewed_records", pa.int64(), nullable=False),
            pa.field("unreviewed_records", pa.int64(), nullable=False),
            pa.field("withdrawn_records_excluded", pa.int64(), nullable=False),
            pa.field("duplicate_source_records_skipped", pa.int64(), nullable=False),
            pa.field("package_less_affected_entries_skipped", pa.int64(), nullable=False),
            pa.field("non_target_ecosystem_affected_entries_skipped", pa.int64(), nullable=False),
            pa.field("normalized_entries_before_deduplication", pa.int64(), nullable=False),
            pa.field("normalized_entries", pa.int64(), nullable=False),
        ]
    )
    return pa.Table.from_pylist(
        [
            {
                "source": row.source,
                "artifact_id": row.artifact_id,
                "archive_filename": row.archive_filename,
                "archive_sha256": row.archive_sha256,
                "records_seen": row.records_seen,
                "reviewed_records": row.reviewed_records,
                "unreviewed_records": row.unreviewed_records,
                "withdrawn_records_excluded": row.withdrawn_records_excluded,
                "duplicate_source_records_skipped": row.duplicate_source_records_skipped,
                "package_less_affected_entries_skipped": (
                    row.package_less_affected_entries_skipped
                ),
                "non_target_ecosystem_affected_entries_skipped": (
                    row.non_target_ecosystem_affected_entries_skipped
                ),
                "normalized_entries_before_deduplication": (
                    row.normalized_entries_before_deduplication
                ),
                "normalized_entries": row.normalized_entries,
            }
            for row in rows
        ],
        schema=schema,
    )


def _discrepancy_table(rows: Sequence[AdvisoryDiscrepancy]) -> pa.Table:
    schema = pa.schema(
        [
            pa.field("mapping_id", pa.string(), nullable=False),
            pa.field("ecosystem", pa.string(), nullable=False),
            pa.field("normalized_package_name", pa.string(), nullable=False),
            pa.field("connected_identifier", pa.string(), nullable=False),
            pa.field("source_names_json", pa.string(), nullable=False),
            pa.field("discrepancy_category", pa.string(), nullable=False),
        ]
    )
    values = [
        {
            "mapping_id": row.mapping_id,
            "ecosystem": row.ecosystem,
            "normalized_package_name": row.normalized_package_name,
            "connected_identifier": row.connected_identifier,
            "source_names_json": canonical_json(list(row.source_names)),
            "discrepancy_category": category.value,
        }
        for row in rows
        for category in row.categories
    ]
    return pa.Table.from_pylist(values, schema=schema)


def _worked_example_table(rows: Sequence[WorkedExample]) -> pa.Table:
    schema = pa.schema(
        [
            pa.field("discrepancy_category", pa.string(), nullable=False),
            pa.field("ecosystem", pa.string(), nullable=False),
            pa.field("normalized_package_name", pa.string(), nullable=False),
            pa.field("connected_identifier", pa.string(), nullable=False),
            pa.field("mapping_id", pa.string(), nullable=False),
        ]
    )
    return pa.Table.from_pylist(
        [
            {
                "discrepancy_category": row.category.value,
                "ecosystem": row.ecosystem,
                "normalized_package_name": row.normalized_package_name,
                "connected_identifier": row.connected_identifier,
                "mapping_id": row.mapping_id,
            }
            for row in rows
        ],
        schema=schema,
    )


def _write_parquet(table: pa.Table, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination.parent, suffix=".parquet", delete=False) as file:
            temporary_path = Path(file.name)
        pq.write_table(
            table,
            temporary_path,
            compression="zstd",
            use_dictionary=False,
            write_statistics=True,
            data_page_version="1.0",
        )
        os.replace(temporary_path, destination)
        destination.chmod(0o644)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _mapping(value: Any, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise AdvisorySourceError(f"{location} must be a string-keyed mapping")
    return value


def _string(value: Any, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisorySourceError(f"{location} must be a non-empty string")
    return value.strip()


def _sha256(value: Any) -> str:
    digest = _string(value, "artifact.expected_sha256").lower()
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise AdvisorySourceError("artifact.expected_sha256 must be 64 lowercase hex characters")
    return digest
