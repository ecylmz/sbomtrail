"""Materialize authenticated GitHub-100k normalized source-label abundance.

The snapshot contains repository labels, not node-ID evidence.  This module
therefore performs syntax normalization only and never strengthens a source
label into a repository-level analytical classification.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import zipfile
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from typing import Any, Final, TextIO, TypeGuard, cast

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.config import load_yaml_mapping
from sbomtrail.identity import normalize_github_repository
from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.discovery import DiscoveryConfig
from sbomtrail.revision.repository_acquisition import (
    CodeProvenance,
    code_provenance_from_payload,
)

SOURCE_ID: Final = "github-100k-sboms"
ARTIFACT_ID: Final = "dataset"
PAIR_OUTPUT: Final = "nominal_pool_pairs.parquet"
SOURCE_EVIDENCE_OUTPUT: Final = "nominal_pool_source_evidence.parquet"
EXCLUSION_OUTPUT: Final = "nominal_pool_candidate_exclusions.parquet"
MANIFEST_NAME: Final = "nominal_pool_manifest.json"
SOURCE_UNIT: Final = "unique_normalized_source_repository_label_ecosystem_pair"
FRONTIER_UNIT: Final = "unique_normalized_source_labels_without_an_exact_candidate_label_match"
CANDIDATE_UNIT: Final = "unique_normalized_candidate_repository_label"
CANDIDATE_SCOPE: Final = "complete_revised_primary_verification_universe"
CANDIDATE_ID_RULE: Final = "sha256_canonical_json_candidate_label_row_v1"
CANDIDATE_MANIFEST_SCHEMA_VERSION: Final = 2
ECOSYSTEM_TYPES: Final = {"npm": "npm", "maven": "Maven", "pypi": "PyPI"}
LABEL_CLASSES: Final = frozenset({"requested", "normalized_requested", "known_alias", "canonical"})
_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_SHA1: Final = re.compile(r"^[0-9a-f]{40}$")
_READ_CHUNK: Final = 1024 * 1024
NOMINAL_POOL_SOURCE_CLOSURE_PATHS: Final = (
    "configs/revision_v1/methodology.yaml",
    "data_sources.yaml",
    "scripts/29_revision_nominal_pool.py",
    "src/sbomtrail/config.py",
    "src/sbomtrail/identity.py",
    "src/sbomtrail/io.py",
    "src/sbomtrail/revision/nominal_pool.py",
    "src/sbomtrail/revision/repository_acquisition.py",
    "uv.lock",
)
CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS: Final = (
    "configs/revision_v1/discovery_queries.yaml",
    "configs/revision_v1/methodology.yaml",
    "scripts/20_revision_discovery_outputs.py",
    "scripts/31_revision_candidate_labels.py",
    "src/sbomtrail/identity.py",
    "src/sbomtrail/io.py",
    "src/sbomtrail/revision/discovery_outputs.py",
    "src/sbomtrail/revision/nominal_pool.py",
    "src/sbomtrail/revision/repository_acquisition.py",
    "src/sbomtrail/revision/reverse_composite.py",
    "uv.lock",
)
DISCOVERY_BINDING_SOURCE_PATHS: Final = frozenset(
    {
        "configs/revision_v1/discovery_queries.yaml",
        "configs/revision_v1/methodology.yaml",
        "scripts/20_revision_discovery_outputs.py",
        "src/sbomtrail/io.py",
        "src/sbomtrail/revision/discovery_outputs.py",
        "src/sbomtrail/revision/repository_acquisition.py",
        "src/sbomtrail/revision/reverse_composite.py",
        "uv.lock",
    }
)
CANDIDATE_MANIFEST_KEYS: Final = frozenset(
    {
        "schema_version",
        "status",
        "unit",
        "scope",
        "id_rule",
        "row_count",
        "label_class_counts",
        "outputs_sha256",
        "discovery_binding",
        "invocation_commit",
        "executor_role",
        "dependency_lock_sha256",
        "methodology_sha256",
        "discovery_query_config_file_sha256",
        "source_closure",
        "source_closure_bundle_sha256",
        "outcome_data_used",
    }
)

PAIR_SCHEMA: Final = pa.schema(
    [
        pa.field("source_id", pa.string(), nullable=False),
        pa.field("normalized_source_repository_label", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("source_document_count", pa.int64(), nullable=False),
    ]
)
SOURCE_EVIDENCE_SCHEMA: Final = pa.schema(
    [
        pa.field("source_id", pa.string(), nullable=False),
        pa.field("source_member", pa.string(), nullable=False),
        pa.field("source_document_index", pa.int64(), nullable=False),
        pa.field("source_document_id", pa.string(), nullable=False),
        pa.field("raw_source_repository_references_json", pa.string(), nullable=False),
        pa.field("raw_ecosystem_external_references_json", pa.string(), nullable=False),
        pa.field("normalized_source_repository_label", pa.string()),
        pa.field("label_parse_status", pa.string(), nullable=False),
        pa.field("ecosystems_json", pa.string(), nullable=False),
        pa.field("parsing_provenance", pa.string(), nullable=False),
    ]
)
CANDIDATE_LABEL_SCHEMA: Final = pa.schema(
    [
        pa.field("candidate_label_id", pa.string(), nullable=False),
        pa.field("candidate_record_id", pa.string(), nullable=False),
        pa.field("candidate_label", pa.string(), nullable=False),
        pa.field("normalized_candidate_label", pa.string(), nullable=False),
        pa.field("label_class", pa.string(), nullable=False),
        pa.field("candidate_source_provenance_json", pa.string(), nullable=False),
    ]
)
CANDIDATE_IDENTITY_SCHEMA: Final = pa.schema(
    [
        pa.field("candidate_record_id", pa.string(), nullable=False),
        pa.field("github_node_id", pa.string(), nullable=False),
        pa.field("requested_identity", pa.string(), nullable=False),
        pa.field("normalized_requested_identity", pa.string(), nullable=False),
        pa.field("known_aliases_json", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("candidate_source_provenance_json", pa.string(), nullable=False),
    ]
)
EXCLUSION_SCHEMA: Final = pa.schema(
    [
        pa.field("source_id", pa.string(), nullable=False),
        pa.field("normalized_source_repository_label", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("source_document_count", pa.int64(), nullable=False),
        pa.field("candidate_label_id", pa.string(), nullable=False),
        pa.field("matched_candidate_label", pa.string(), nullable=False),
        pa.field("candidate_label_class", pa.string(), nullable=False),
        pa.field("candidate_ledger_sha256", pa.string(), nullable=False),
        pa.field("candidate_manifest_sha256", pa.string(), nullable=False),
    ]
)


class NominalPoolError(RuntimeError):
    """Raised when input or output evidence violates the frozen contract."""


@dataclass(frozen=True)
class FrozenNominalPoolSource:
    path: Path
    expected_size_bytes: int
    expected_sha256: str
    registry_sha256: str


@dataclass(frozen=True)
class NominalPoolOutputs:
    pairs: Path
    source_evidence: Path
    exclusions: Path
    manifest: Path
    pair_sha256: str
    unique_unmatched_pair_count: int


@dataclass(frozen=True)
class CandidateLabel:
    candidate_label_id: str
    candidate_record_id: str
    candidate_label: str
    normalized_candidate_label: str
    label_class: str
    candidate_source_provenance_json: str


def build_candidate_label_ledger(
    *,
    candidate_identity_ledger: Path,
    terminal_discovery_composite: Path,
    final_candidate_output_manifest: Path,
    output_directory: Path,
    code_provenance: CodeProvenance,
    dependency_lock_sha256: str,
    methodology_sha256: str,
    discovery_query_config_file_sha256: str,
    discovery_config: DiscoveryConfig,
    repository_root: Path,
) -> tuple[Path, Path]:
    """Derive deterministic label evidence from one terminal discovery identity ledger."""
    for digest in (
        dependency_lock_sha256,
        methodology_sha256,
        discovery_query_config_file_sha256,
    ):
        _sha256(digest)
    if output_directory.exists():
        raise NominalPoolError(f"refusing to overwrite output directory: {output_directory}")
    if final_candidate_output_manifest.name != "manifest.json":
        raise NominalPoolError("final discovery output manifest must be the package manifest.json")
    final_manifest = _mapping(
        json.loads(final_candidate_output_manifest.read_text(encoding="utf-8")),
        "final discovery output manifest",
    )
    static_run_sha256 = _sha256(
        _nonempty_string(final_manifest.get("run_manifest_sha256"), "run manifest hash")
    )
    try:
        from sbomtrail.revision.reverse_composite import validate_fixed_point_composite

        validated_composite = validate_fixed_point_composite(
            composite_manifest=terminal_discovery_composite,
            evidence_root=terminal_discovery_composite.parent,
            static_run_manifest_sha256=static_run_sha256,
            base_config=discovery_config,
            repository_root=repository_root.resolve(),
        )
    except (OSError, RuntimeError, ValueError) as exception:
        raise NominalPoolError(
            f"terminal discovery semantic replay failed: {exception}"
        ) from exception
    if validated_composite.manifest_sha256 != sha256_file(terminal_discovery_composite):
        raise NominalPoolError("terminal discovery semantic replay hash mismatch")
    expected_identity_ledger = (
        final_candidate_output_manifest.parent / "candidate_identities.parquet"
    )
    if (
        candidate_identity_ledger.resolve() != expected_identity_ledger.resolve()
        or candidate_identity_ledger.name != "candidate_identities.parquet"
        or candidate_identity_ledger.is_symlink()
    ):
        raise NominalPoolError(
            "candidate identity ledger must be the exact sibling candidate_identities.parquet"
        )
    code_provenance = code_provenance_from_payload(code_provenance.payload())
    closure_files = {item.path: item.sha256 for item in code_provenance.executed_source_files}
    if set(closure_files) != set(CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS):
        raise NominalPoolError("candidate-label source-closure inventory is not exact")
    if (
        closure_files["uv.lock"] != dependency_lock_sha256
        or closure_files["configs/revision_v1/methodology.yaml"] != methodology_sha256
        or closure_files["configs/revision_v1/discovery_queries.yaml"]
        != discovery_query_config_file_sha256
    ):
        raise NominalPoolError("candidate-label source/config/lock provenance does not reconcile")
    final_outputs = _mapping(final_manifest.get("outputs"), "final discovery outputs")
    identity_hash = sha256_file(candidate_identity_ledger)
    if final_outputs.get(candidate_identity_ledger.name) != identity_hash:
        raise NominalPoolError(
            "candidate identity ledger is not authenticated by final discovery output"
        )
    if not pq.read_schema(candidate_identity_ledger).equals(
        CANDIDATE_IDENTITY_SCHEMA, check_metadata=False
    ):
        raise NominalPoolError("candidate identity ledger Arrow schema mismatch")
    rows = pq.read_table(candidate_identity_ledger).to_pylist()
    if not rows:
        raise NominalPoolError("candidate identity ledger must not be empty")
    labels: list[dict[str, str]] = []
    seen_records: set[str] = set()
    for row in rows:
        record_id = _sha256(_nonempty_string(row["candidate_record_id"], "candidate_record_id"))
        github_node_id = _nonempty_string(row["github_node_id"], "github_node_id")
        requested = _nonempty_string(row["requested_identity"], "requested_identity")
        normalized_requested = _normalized_label(row["normalized_requested_identity"])
        canonical = _normalized_label(row["canonical_repository"])
        if normalize_github_repository(requested) != normalized_requested:
            raise NominalPoolError("requested and normalized candidate identities do not reconcile")
        aliases_raw = _is_string_sequence_json(row["known_aliases_json"], "known aliases")
        aliases = tuple(_normalized_label(alias) for alias in aliases_raw)
        if aliases != tuple(sorted(set(aliases))):
            raise NominalPoolError("candidate aliases are not normalized, sorted, and unique")
        source_provenance = _canonical_json(
            _mapping(
                json.loads(
                    _nonempty_string(
                        row["candidate_source_provenance_json"],
                        "candidate source provenance",
                    )
                ),
                "candidate source provenance",
            )
        )
        _validate_candidate_identity_source_provenance(
            json.loads(source_provenance),
            github_node_id=github_node_id,
            requested_identity=requested,
            known_aliases=aliases,
            canonical_repository=canonical,
        )
        expected_record_id = candidate_record_id(
            github_node_id=github_node_id,
            requested_identity=requested,
            normalized_requested_identity=normalized_requested,
            known_aliases=aliases,
            canonical_repository=canonical,
            candidate_source_provenance_json=source_provenance,
        )
        if record_id != expected_record_id or record_id in seen_records:
            raise NominalPoolError("candidate identity record ID is invalid or duplicate")
        seen_records.add(record_id)
        label_values = (
            (requested, "requested"),
            (normalized_requested, "normalized_requested"),
            *((alias, "known_alias") for alias in aliases),
            (canonical, "canonical"),
        )
        for label, label_class in label_values:
            normalized = normalize_github_repository(label)
            provenance = _canonical_json(
                {
                    "candidate_identity_ledger_sha256": identity_hash,
                    "candidate_record_id": record_id,
                    "github_node_id": github_node_id,
                    "source_provenance": json.loads(source_provenance),
                }
            )
            labels.append(
                {
                    "candidate_label_id": candidate_label_id(
                        candidate_record_id=record_id,
                        candidate_label=label,
                        normalized_candidate_label=normalized,
                        label_class=label_class,
                        candidate_source_provenance_json=provenance,
                    ),
                    "candidate_record_id": record_id,
                    "candidate_label": label,
                    "normalized_candidate_label": normalized,
                    "label_class": label_class,
                    "candidate_source_provenance_json": provenance,
                }
            )
    labels.sort(
        key=lambda row: (
            row["candidate_record_id"],
            row["label_class"],
            row["normalized_candidate_label"],
            row["candidate_label_id"],
        )
    )
    label_ids = [row["candidate_label_id"] for row in labels]
    if len(label_ids) != len(set(label_ids)):
        raise NominalPoolError("derived candidate-label IDs are not unique")
    binding = _candidate_discovery_binding(
        terminal_discovery_composite, final_candidate_output_manifest
    )
    _validate_candidate_discovery_binding(
        {"discovery_binding": binding},
        composite_path=terminal_discovery_composite,
        final_output_manifest_path=final_candidate_output_manifest,
    )
    if binding["discovery_config_sha256"] != discovery_query_config_file_sha256:
        raise NominalPoolError("candidate source closure and discovery config do not reconcile")
    _validate_cross_closure(
        {"source_closure": code_provenance.payload()}, final_candidate_output_manifest
    )
    output_directory.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{output_directory.name}-", dir=output_directory.parent))
    try:
        ledger = stage / "candidate_labels.parquet"
        _write_parquet(pa.Table.from_pylist(labels, schema=CANDIDATE_LABEL_SCHEMA), ledger)
        closure_payload = code_provenance.payload()
        manifest = {
            "schema_version": CANDIDATE_MANIFEST_SCHEMA_VERSION,
            "status": "COMPLETE",
            "unit": CANDIDATE_UNIT,
            "scope": CANDIDATE_SCOPE,
            "id_rule": CANDIDATE_ID_RULE,
            "row_count": len(labels),
            "label_class_counts": dict(
                sorted(Counter(row["label_class"] for row in labels).items())
            ),
            "outputs_sha256": {ledger.name: sha256_file(ledger)},
            "discovery_binding": binding,
            "invocation_commit": code_provenance.executing_commit,
            "executor_role": code_provenance.executing_repository_role,
            "dependency_lock_sha256": dependency_lock_sha256,
            "methodology_sha256": methodology_sha256,
            "discovery_query_config_file_sha256": discovery_query_config_file_sha256,
            "source_closure": closure_payload,
            "source_closure_bundle_sha256": code_provenance.executed_source_bundle_sha256,
            "outcome_data_used": False,
        }
        atomic_write_text(
            stage / "manifest.json",
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        os.replace(stage, output_directory)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return output_directory / "candidate_labels.parquet", output_directory / "manifest.json"


def load_frozen_nominal_pool_source(config_path: Path) -> FrozenNominalPoolSource:
    """Resolve the one frozen GitHub-100k archive from the source registry."""
    root = load_yaml_mapping(config_path)
    if root.get("schema_version") != 1:
        raise NominalPoolError("unsupported data-source registry schema")
    raw_sources = root.get("sources")
    if not _is_sequence(raw_sources):
        raise NominalPoolError("data_sources.sources must be a sequence")
    matches = [
        _mapping(raw, "data source")
        for raw in raw_sources
        if isinstance(raw, Mapping) and raw.get("id") == SOURCE_ID
    ]
    if len(matches) != 1:
        raise NominalPoolError(f"expected exactly one {SOURCE_ID} source, found {len(matches)}")
    source = matches[0]
    if source.get("source_type") != "researcher_generated_sbom_snapshot":
        raise NominalPoolError("GitHub-100k source type violates the frozen contract")
    if source.get("acquisition_status") != "acquired_full":
        raise NominalPoolError("GitHub-100k source is not registered as fully acquired")
    raw_artifacts = source.get("artifacts")
    if not _is_sequence(raw_artifacts):
        raise NominalPoolError(f"{SOURCE_ID}.artifacts must be a sequence")
    artifacts = [
        _mapping(raw, "source artifact")
        for raw in raw_artifacts
        if isinstance(raw, Mapping) and raw.get("id") == ARTIFACT_ID
    ]
    if len(artifacts) != 1:
        raise NominalPoolError(
            f"expected exactly one {SOURCE_ID}/{ARTIFACT_ID} artifact, found {len(artifacts)}"
        )
    artifact = artifacts[0]
    if artifact.get("role") != "full_researcher_generated_snapshot":
        raise NominalPoolError("GitHub-100k artifact role violates the frozen contract")
    local_name = _nonempty_string(artifact.get("local_name"), "artifact.local_name")
    expected_sha256 = _sha256(
        _nonempty_string(artifact.get("expected_sha256"), "artifact.expected_sha256")
    )
    expected_size = artifact.get("expected_size_bytes")
    if not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size <= 0:
        raise NominalPoolError("artifact.expected_size_bytes must be a positive integer")
    local_root = Path(_nonempty_string(source.get("local_path"), "source.local_path"))
    if not local_root.is_absolute():
        local_root = config_path.resolve().parent / local_root
    return FrozenNominalPoolSource(
        path=local_root / local_name,
        expected_size_bytes=expected_size,
        expected_sha256=expected_sha256,
        registry_sha256=sha256_file(config_path),
    )


def verify_frozen_nominal_pool_source(source: FrozenNominalPoolSource) -> str:
    """Verify byte size and SHA-256 before opening the archive."""
    if not source.path.is_file():
        raise NominalPoolError(f"frozen GitHub-100k archive is missing: {source.path}")
    observed_size = source.path.stat().st_size
    if observed_size != source.expected_size_bytes:
        raise NominalPoolError(
            f"GitHub-100k archive size mismatch: expected {source.expected_size_bytes}, "
            f"observed {observed_size}"
        )
    observed_hash = sha256_file(source.path)
    if observed_hash != source.expected_sha256:
        raise NominalPoolError(
            f"GitHub-100k archive SHA-256 mismatch: expected {source.expected_sha256}, "
            f"observed {observed_hash}"
        )
    return observed_hash


def materialize_nominal_pool(
    *,
    source: FrozenNominalPoolSource,
    candidate_label_ledger: Path,
    candidate_label_manifest: Path,
    terminal_discovery_composite: Path,
    final_candidate_output_manifest: Path,
    output_directory: Path,
    run_id: str,
    code_provenance: CodeProvenance,
    dependency_lock_sha256: str,
    methodology_sha256: str,
) -> NominalPoolOutputs:
    """Build source-label pairs and an authenticated exact-match exclusion ledger."""
    if not run_id.strip():
        raise NominalPoolError("run_id must be non-empty")
    _sha256(dependency_lock_sha256)
    _sha256(methodology_sha256)
    if output_directory.exists():
        raise NominalPoolError(f"refusing to overwrite output directory: {output_directory}")
    code_provenance = code_provenance_from_payload(code_provenance.payload())
    if code_provenance.executing_commit != code_provenance.executing_commit.lower() or (
        _SHA1.fullmatch(code_provenance.executing_commit) is None
    ):
        raise NominalPoolError("code provenance has an invalid invocation commit")
    closure_files = {item.path: item.sha256 for item in code_provenance.executed_source_files}
    if set(closure_files) != set(NOMINAL_POOL_SOURCE_CLOSURE_PATHS):
        raise NominalPoolError("source-closure path inventory is not exact")
    if (
        closure_files["data_sources.yaml"] != source.registry_sha256
        or closure_files["configs/revision_v1/methodology.yaml"] != methodology_sha256
        or closure_files["uv.lock"] != dependency_lock_sha256
    ):
        raise NominalPoolError("source/config/dependency-lock provenance does not reconcile")
    source_hash = verify_frozen_nominal_pool_source(source)
    candidates, candidate_hash, candidate_manifest_hash = load_authenticated_candidate_labels(
        candidate_label_ledger,
        candidate_label_manifest,
        terminal_discovery_composite,
        final_candidate_output_manifest,
    )
    candidates_by_label: dict[str, list[CandidateLabel]] = {}
    for candidate in candidates:
        candidates_by_label.setdefault(candidate.normalized_candidate_label, []).append(candidate)

    pair_documents: Counter[tuple[str, str]] = Counter()
    evidence_rows: list[dict[str, object]] = []
    global_counts = {
        "archive_members": 0,
        "documents_seen": 0,
        "malformed_members": 0,
        "malformed_documents": 0,
        "documents_without_target_ecosystem": 0,
    }
    ecosystem_counts: dict[str, dict[str, int | str]] = {
        ecosystem: {
            "resolved_repository_label_documents": 0,
            "unresolved_repository_label_documents": 0,
            "ambiguous_repository_label_documents": 0,
            "pair_observations": 0,
            "raw_unique_source_label_pairs": 0,
            "excluded_unique_source_label_pairs": 0,
            "unmatched_unique_source_label_pairs": 0,
            "status": "INCOMPLETE",
        }
        for ecosystem in ECOSYSTEM_TYPES.values()
    }
    try:
        with zipfile.ZipFile(source.path) as archive:
            members = _validated_members(archive)
            global_counts["archive_members"] = len(members)
            for member in members:
                member_index = 0
                try:
                    with archive.open(member, "r") as binary:
                        text = io.TextIOWrapper(binary, encoding="utf-8-sig", errors="strict")
                        for document in _iter_json_objects(text):
                            member_index += 1
                            global_counts["documents_seen"] += 1
                            structurally_valid = _is_structurally_valid_spdx(document)
                            if structurally_valid:
                                raw_ecosystem_references = _ecosystem_external_references(document)
                                ecosystems = ecosystems_from_external_references(
                                    raw_ecosystem_references
                                )
                                raw_references, normalized_label, parse_status = _source_label(
                                    document
                                )
                            else:
                                global_counts["malformed_documents"] += 1
                                ecosystems = ()
                                raw_ecosystem_references = ()
                                raw_references, normalized_label, parse_status = (
                                    (),
                                    None,
                                    "STRUCTURALLY_MALFORMED",
                                )
                            if structurally_valid and not ecosystems:
                                global_counts["documents_without_target_ecosystem"] += 1
                            evidence_rows.append(
                                {
                                    "source_id": SOURCE_ID,
                                    "source_member": member.filename,
                                    "source_document_index": member_index,
                                    "source_document_id": f"{member.filename}#{member_index}",
                                    "raw_source_repository_references_json": _canonical_json(
                                        raw_references
                                    ),
                                    "raw_ecosystem_external_references_json": _canonical_json(
                                        raw_ecosystem_references
                                    ),
                                    "normalized_source_repository_label": normalized_label,
                                    "label_parse_status": parse_status,
                                    "ecosystems_json": _canonical_json(ecosystems),
                                    "parsing_provenance": (
                                        "SPDX_DESCRIBED_PACKAGE_SOURCE_LABEL_SYNTAX_NORMALIZATION_V1"
                                    ),
                                }
                            )
                            for ecosystem in ecosystems:
                                counts = ecosystem_counts[ecosystem]
                                if normalized_label is None:
                                    key = (
                                        "ambiguous_repository_label_documents"
                                        if parse_status == "AMBIGUOUS"
                                        else "unresolved_repository_label_documents"
                                    )
                                    counts[key] = cast(int, counts[key]) + 1
                                    continue
                                counts["resolved_repository_label_documents"] = (
                                    cast(int, counts["resolved_repository_label_documents"]) + 1
                                )
                                counts["pair_observations"] = (
                                    cast(int, counts["pair_observations"]) + 1
                                )
                                pair_documents[(normalized_label, ecosystem)] += 1
                except (json.JSONDecodeError, UnicodeDecodeError, zipfile.BadZipFile):
                    global_counts["malformed_members"] += 1
                    global_counts["malformed_documents"] += 1
    except NominalPoolError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        raise NominalPoolError("GitHub-100k ZIP traversal failed") from error

    exclusions: list[dict[str, object]] = []
    unmatched_pairs: list[dict[str, object]] = []
    for (label, ecosystem), document_count in sorted(pair_documents.items()):
        matches = candidates_by_label.get(label, [])
        if matches:
            for candidate in sorted(
                matches, key=lambda item: (item.label_class, item.candidate_label_id)
            ):
                exclusions.append(
                    {
                        "source_id": SOURCE_ID,
                        "normalized_source_repository_label": label,
                        "ecosystem": ecosystem,
                        "source_document_count": document_count,
                        "candidate_label_id": candidate.candidate_label_id,
                        "matched_candidate_label": candidate.normalized_candidate_label,
                        "candidate_label_class": candidate.label_class,
                        "candidate_ledger_sha256": candidate_hash,
                        "candidate_manifest_sha256": candidate_manifest_hash,
                    }
                )
            ecosystem_counts[ecosystem]["excluded_unique_source_label_pairs"] = (
                cast(int, ecosystem_counts[ecosystem]["excluded_unique_source_label_pairs"]) + 1
            )
        else:
            unmatched_pairs.append(
                {
                    "source_id": SOURCE_ID,
                    "normalized_source_repository_label": label,
                    "ecosystem": ecosystem,
                    "source_document_count": document_count,
                }
            )
    for ecosystem in ECOSYSTEM_TYPES.values():
        counts = ecosystem_counts[ecosystem]
        counts["raw_unique_source_label_pairs"] = sum(
            pair_ecosystem == ecosystem for _, pair_ecosystem in pair_documents
        )
        counts["unmatched_unique_source_label_pairs"] = sum(
            row["ecosystem"] == ecosystem for row in unmatched_pairs
        )
        complete = (
            global_counts["archive_members"] > 0
            and global_counts["documents_seen"] > 0
            and global_counts["malformed_documents"] == 0
            and counts["unresolved_repository_label_documents"] == 0
            and counts["ambiguous_repository_label_documents"] == 0
        )
        counts["status"] = "COMPLETE" if complete else "INCOMPLETE"
    complete_count = sum(row["status"] == "COMPLETE" for row in ecosystem_counts.values())
    status = (
        "COMPLETE"
        if complete_count == len(ECOSYSTEM_TYPES)
        else "PARTIALLY_COMPLETE"
        if complete_count
        else "INCOMPLETE"
    )

    output_directory.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{output_directory.name}-", dir=output_directory.parent))
    try:
        tables = {
            PAIR_OUTPUT: pa.Table.from_pylist(unmatched_pairs, schema=PAIR_SCHEMA),
            SOURCE_EVIDENCE_OUTPUT: pa.Table.from_pylist(
                sorted(evidence_rows, key=lambda row: cast(str, row["source_document_id"])),
                schema=SOURCE_EVIDENCE_SCHEMA,
            ),
            EXCLUSION_OUTPUT: pa.Table.from_pylist(exclusions, schema=EXCLUSION_SCHEMA),
        }
        hashes: dict[str, str] = {}
        for name, table in sorted(tables.items()):
            _write_parquet(table, stage / name)
            hashes[name] = sha256_file(stage / name)
        closure_payload = code_provenance.payload()
        manifest: dict[str, object] = {
            "schema_version": 2,
            "status": status,
            "source_id": SOURCE_ID,
            "source_artifact_id": ARTIFACT_ID,
            "source_artifact_sha256": source_hash,
            "source_artifact_size_bytes": source.expected_size_bytes,
            "source_registry_sha256": source.registry_sha256,
            "methodology_sha256": methodology_sha256,
            "run_id": run_id,
            "invocation_commit": code_provenance.executing_commit,
            "executor_role": code_provenance.executing_repository_role,
            "dependency_lock_sha256": dependency_lock_sha256,
            "source_closure": closure_payload,
            "source_closure_bundle_sha256": (code_provenance.executed_source_bundle_sha256),
            "source_unit": SOURCE_UNIT,
            "unit": FRONTIER_UNIT,
            "candidate_ledger": {
                "status": "COMPLETE",
                "unit": CANDIDATE_UNIT,
                "scope": CANDIDATE_SCOPE,
                "id_rule": CANDIDATE_ID_RULE,
                "ledger_sha256": candidate_hash,
                "manifest_sha256": candidate_manifest_hash,
                "row_count": len(candidates),
                "expansion_ecosystems": sorted(ECOSYSTEM_TYPES.values()),
                "match_rule": "exact_normalized_label_equality",
            },
            "ecosystem_rule": (
                "SPDX package externalRef with case-insensitive referenceType=purl and "
                "valid locator type exactly npm, maven, or pypi"
            ),
            "interpretation": (
                "Bounded snapshot normalized-source-label abundance after conservative "
                "exact candidate-label exclusion; no untreated status, eligibility, overlap, "
                "common support, balance, or historical comparability."
            ),
            "outcome_data_used": False,
            "global_counts": global_counts,
            "ecosystem_completeness": ecosystem_counts,
            "output_row_counts": {name: table.num_rows for name, table in sorted(tables.items())},
            "output_schemas": {
                name: _schema_payload(table.schema) for name, table in sorted(tables.items())
            },
            "outputs_sha256": dict(sorted(hashes.items())),
        }
        manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        atomic_write_text(stage / MANIFEST_NAME, manifest_text)
        os.replace(stage, output_directory)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    pair_path = output_directory / PAIR_OUTPUT
    return NominalPoolOutputs(
        pairs=pair_path,
        source_evidence=output_directory / SOURCE_EVIDENCE_OUTPUT,
        exclusions=output_directory / EXCLUSION_OUTPUT,
        manifest=output_directory / MANIFEST_NAME,
        pair_sha256=sha256_file(pair_path),
        unique_unmatched_pair_count=len(unmatched_pairs),
    )


def load_authenticated_candidate_labels(
    ledger_path: Path,
    manifest_path: Path,
    composite_path: Path,
    final_output_manifest_path: Path,
) -> tuple[tuple[CandidateLabel, ...], str, str]:
    if not all(
        path.is_file()
        for path in (ledger_path, manifest_path, composite_path, final_output_manifest_path)
    ):
        raise NominalPoolError(
            "candidate-label ledger, manifest, terminal composite, and final discovery "
            "output manifest are all required"
        )
    ledger_hash = sha256_file(ledger_path)
    manifest_hash = sha256_file(manifest_path)
    manifest = _mapping(json.loads(manifest_path.read_text(encoding="utf-8")), "candidate manifest")
    if set(manifest) != CANDIDATE_MANIFEST_KEYS or manifest.get("outcome_data_used") is not False:
        raise NominalPoolError("candidate-label manifest schema is not exact")
    required = {
        "schema_version": CANDIDATE_MANIFEST_SCHEMA_VERSION,
        "status": "COMPLETE",
        "unit": CANDIDATE_UNIT,
        "scope": CANDIDATE_SCOPE,
        "id_rule": CANDIDATE_ID_RULE,
    }
    if any(manifest.get(key) != value for key, value in required.items()):
        raise NominalPoolError("candidate-label manifest completeness/unit/scope mismatch")
    _validate_candidate_discovery_binding(
        manifest,
        composite_path=composite_path,
        final_output_manifest_path=final_output_manifest_path,
    )
    _validate_candidate_source_closure(manifest)
    binding = _mapping(manifest.get("discovery_binding"), "candidate discovery binding")
    if manifest.get("discovery_query_config_file_sha256") != binding.get("discovery_config_sha256"):
        raise NominalPoolError("candidate source closure and discovery config do not reconcile")
    _validate_cross_closure(manifest, final_output_manifest_path)
    outputs = _mapping(manifest.get("outputs_sha256"), "candidate manifest outputs")
    if set(outputs) != {ledger_path.name}:
        raise NominalPoolError("candidate-label manifest output inventory is not exact")
    if outputs.get(ledger_path.name) != ledger_hash:
        raise NominalPoolError("candidate-label ledger hash is not authenticated")
    if manifest.get("row_count") != pq.read_metadata(ledger_path).num_rows:
        raise NominalPoolError("candidate-label ledger row count does not reconcile")
    schema = pq.read_schema(ledger_path)
    if not schema.equals(CANDIDATE_LABEL_SCHEMA, check_metadata=False):
        raise NominalPoolError("candidate-label ledger Arrow schema mismatch")
    rows = pq.read_table(ledger_path).to_pylist()
    labels: list[CandidateLabel] = []
    seen_ids: set[str] = set()
    seen_rows: set[tuple[str, str, str]] = set()
    for row in rows:
        label_id = _sha256(_nonempty_string(row["candidate_label_id"], "candidate_label_id"))
        record_id = _nonempty_string(row["candidate_record_id"], "candidate_record_id")
        raw_label = _nonempty_string(row["candidate_label"], "candidate_label")
        normalized = _normalized_label(row["normalized_candidate_label"])
        if normalize_github_repository(raw_label) != normalized:
            raise NominalPoolError("candidate raw and normalized labels do not reconcile")
        label_class = _nonempty_string(row["label_class"], "label_class")
        if label_class not in LABEL_CLASSES:
            raise NominalPoolError(f"unsupported candidate label class: {label_class}")
        provenance = _canonical_json(
            _mapping(
                json.loads(
                    _nonempty_string(
                        row["candidate_source_provenance_json"],
                        "candidate_source_provenance_json",
                    )
                ),
                "candidate source provenance",
            )
        )
        expected_label_id = candidate_label_id(
            candidate_record_id=record_id,
            candidate_label=raw_label,
            normalized_candidate_label=normalized,
            label_class=label_class,
            candidate_source_provenance_json=provenance,
        )
        if label_id != expected_label_id:
            raise NominalPoolError("candidate-label ID does not reconcile with row content")
        identity = (record_id, normalized, label_class)
        if label_id in seen_ids or identity in seen_rows:
            raise NominalPoolError("candidate-label ledger contains duplicate identity")
        seen_ids.add(label_id)
        seen_rows.add(identity)
        labels.append(
            CandidateLabel(label_id, record_id, raw_label, normalized, label_class, provenance)
        )
    class_counts = Counter(item.label_class for item in labels)
    if manifest.get("label_class_counts") != dict(sorted(class_counts.items())):
        raise NominalPoolError("candidate-label class counts do not reconcile")
    return tuple(labels), ledger_hash, manifest_hash


def _validate_candidate_discovery_binding(
    manifest: Mapping[str, Any],
    *,
    composite_path: Path,
    final_output_manifest_path: Path,
) -> None:
    binding = _mapping(manifest.get("discovery_binding"), "candidate discovery binding")
    expected_keys = {
        "status",
        "terminal_composite_sha256",
        "final_candidate_output_manifest_sha256",
        "static_run_manifest_sha256",
        "discovery_config_sha256",
        "source_tree_sha256",
    }
    if set(binding) != expected_keys or binding.get("status") != "DISCOVERY_FIXED_POINT":
        raise NominalPoolError("candidate discovery binding schema/status is invalid")
    for key in expected_keys - {"status"}:
        _sha256(_nonempty_string(binding.get(key), f"discovery_binding.{key}"))
    if binding["terminal_composite_sha256"] != sha256_file(composite_path):
        raise NominalPoolError("candidate ledger is not bound to the supplied terminal composite")
    if binding["final_candidate_output_manifest_sha256"] != sha256_file(final_output_manifest_path):
        raise NominalPoolError(
            "candidate ledger is not bound to the supplied final discovery output"
        )
    composite = _mapping(
        json.loads(composite_path.read_text(encoding="utf-8")), "terminal composite"
    )
    composite_keys = {
        "schema_version",
        "status",
        "static_run",
        "ready_source_snapshot",
        "initial_repository_snapshot",
        "ref_resolution_ledger",
        "seed_manifest",
        "iterations",
        "terminal_coordinate_sha256",
        "outputs",
        "source_manifest",
        "source_tree_sha256",
        "invocation",
    }
    if (
        set(composite) != composite_keys
        or composite.get("schema_version") != 1
        or composite.get("status") != "DISCOVERY_FIXED_POINT"
        or composite.get("source_tree_sha256") != binding["source_tree_sha256"]
    ):
        raise NominalPoolError("supplied discovery composite is not terminal or source-bound")
    composite_outputs = _mapping(composite.get("outputs"), "terminal composite outputs")
    if set(composite_outputs) != {"candidate_identities.parquet"}:
        raise NominalPoolError("terminal composite output inventory is invalid")
    candidate_reference = _mapping(
        composite_outputs["candidate_identities.parquet"],
        "terminal candidate identity reference",
    )
    if set(candidate_reference) != {"path", "sha256"}:
        raise NominalPoolError("terminal candidate identity reference schema is invalid")
    candidate_relative = _nonempty_string(
        candidate_reference.get("path"), "terminal candidate identity path"
    )
    candidate_digest = _sha256(
        _nonempty_string(candidate_reference.get("sha256"), "terminal candidate identity hash")
    )
    if candidate_relative != "outputs/candidate_identities.parquet":
        raise NominalPoolError("terminal candidate identity path is not canonical")
    composite_candidate_path = composite_path.parent / "outputs/candidate_identities.parquet"
    if (
        not composite_candidate_path.is_file()
        or composite_candidate_path.is_symlink()
        or sha256_file(composite_candidate_path) != candidate_digest
    ):
        raise NominalPoolError("terminal candidate identity reference does not authenticate file")
    final_output = _mapping(
        json.loads(final_output_manifest_path.read_text(encoding="utf-8")),
        "final discovery output manifest",
    )
    final_output_keys = {
        "schema_version",
        "status",
        "run_id",
        "run_manifest_sha256",
        "composite_manifest_sha256",
        "source_tree_sha256",
        "source_manifest",
        "discovery_config_sha256",
        "static_query_count",
        "dynamic_query_count",
        "iteration_count",
        "unique_repository_count",
        "unique_blob_count",
        "outputs",
    }
    if (
        set(final_output) != final_output_keys
        or final_output.get("schema_version") != 2
        or final_output.get("status") != "DISCOVERY_FIXED_POINT"
        or final_output.get("composite_manifest_sha256") != binding["terminal_composite_sha256"]
        or final_output.get("run_manifest_sha256") != binding["static_run_manifest_sha256"]
        or final_output.get("discovery_config_sha256") != binding["discovery_config_sha256"]
        or final_output.get("source_tree_sha256") != binding["source_tree_sha256"]
    ):
        raise NominalPoolError("final discovery output does not reconcile with terminal binding")
    source_manifest = final_output.get("source_manifest")
    if (
        not _is_sequence(source_manifest)
        or not source_manifest
        or source_manifest != composite.get("source_manifest")
        or _validated_source_manifest_hash(source_manifest) != binding["source_tree_sha256"]
    ):
        raise NominalPoolError("terminal discovery source manifest does not reconcile")
    for key in (
        "static_query_count",
        "dynamic_query_count",
        "iteration_count",
        "unique_repository_count",
        "unique_blob_count",
    ):
        value = final_output.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise NominalPoolError("final discovery output counts are invalid")
    output_hashes = _mapping(final_output.get("outputs"), "final discovery outputs")
    expected_output_names = {
        "candidate_identities.parquet",
        "discovery_overlap.parquet",
        "discovery_yield.parquet",
        "query_completeness.parquet",
        "recall_membership.parquet",
    }
    if set(output_hashes) != expected_output_names or any(
        not isinstance(name, str) or not name or _SHA256.fullmatch(str(digest)) is None
        for name, digest in output_hashes.items()
    ):
        raise NominalPoolError("final discovery output inventory is not exact or valid")
    if output_hashes["candidate_identities.parquet"] != candidate_digest:
        raise NominalPoolError(
            "terminal composite and final discovery candidate identities do not reconcile"
        )
    if final_output_manifest_path.is_symlink():
        raise NominalPoolError("final discovery output manifest must not be a symlink")
    for name, digest in output_hashes.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise NominalPoolError("final discovery output path is unsafe")
        output_path = final_output_manifest_path.parent / Path(*relative.parts)
        if (
            not output_path.is_file()
            or output_path.is_symlink()
            or sha256_file(output_path) != digest
        ):
            raise NominalPoolError("final discovery output inventory does not authenticate files")


def _candidate_discovery_binding(
    composite_path: Path, final_output_manifest_path: Path
) -> dict[str, str]:
    final_output = _mapping(
        json.loads(final_output_manifest_path.read_text(encoding="utf-8")),
        "final discovery output manifest",
    )
    return {
        "status": "DISCOVERY_FIXED_POINT",
        "terminal_composite_sha256": sha256_file(composite_path),
        "final_candidate_output_manifest_sha256": sha256_file(final_output_manifest_path),
        "static_run_manifest_sha256": _sha256(
            _nonempty_string(final_output.get("run_manifest_sha256"), "run manifest hash")
        ),
        "discovery_config_sha256": _sha256(
            _nonempty_string(final_output.get("discovery_config_sha256"), "config hash")
        ),
        "source_tree_sha256": _sha256(
            _nonempty_string(final_output.get("source_tree_sha256"), "source tree hash")
        ),
    }


def _validate_candidate_identity_source_provenance(
    value: object,
    *,
    github_node_id: str,
    requested_identity: str,
    known_aliases: tuple[str, ...],
    canonical_repository: str,
) -> None:
    provenance = _mapping(value, "candidate identity source provenance")
    if set(provenance) != {"recall_memberships", "ready_source_membership"}:
        raise NominalPoolError("candidate identity source provenance schema is invalid")
    memberships = _is_mapping_sequence(
        provenance.get("recall_memberships"), "candidate recall memberships"
    )
    expected_membership_keys = {
        "query_id",
        "channel",
        "partition_id",
        "requested_identity",
        "path",
        "blob_sha",
        "repository_database_id",
        "retrieval_stage",
        "iteration",
    }
    membership_order: list[tuple[str, str, str, str]] = []
    membership_rows: list[str] = []
    requested_values: set[str] = set()
    for membership in memberships:
        if set(membership) != expected_membership_keys:
            raise NominalPoolError("candidate recall membership schema is invalid")
        for key in (
            "query_id",
            "channel",
            "partition_id",
            "requested_identity",
            "path",
            "blob_sha",
            "retrieval_stage",
        ):
            _nonempty_string(membership.get(key), f"candidate membership {key}")
        database_id = membership.get("repository_database_id")
        if not isinstance(database_id, int) or isinstance(database_id, bool) or database_id <= 0:
            raise NominalPoolError("candidate membership database ID is invalid")
        requested = cast(str, membership["requested_identity"])
        normalize_github_repository(requested)
        requested_values.add(requested)
        stage = membership.get("retrieval_stage")
        iteration = membership.get("iteration")
        channel = membership.get("channel")
        if stage == "static":
            if iteration is not None or channel == "reverse_external_coordinate":
                raise NominalPoolError("static candidate membership provenance contradicts")
        elif stage == "dynamic":
            if (
                not isinstance(iteration, int)
                or isinstance(iteration, bool)
                or iteration < 1
                or channel != "reverse_external_coordinate"
            ):
                raise NominalPoolError("dynamic candidate membership provenance contradicts")
        else:
            raise NominalPoolError("candidate membership retrieval stage is invalid")
        membership_order.append(
            (
                cast(str, membership["query_id"]),
                cast(str, membership["partition_id"]),
                cast(str, membership["path"]),
                cast(str, membership["blob_sha"]),
            )
        )
        membership_rows.append(_canonical_json(membership))
    if membership_order != sorted(membership_order) or len(membership_rows) != len(
        set(membership_rows)
    ):
        raise NominalPoolError("candidate recall memberships are not sorted and unique")
    ready_raw = provenance.get("ready_source_membership")
    if ready_raw is not None:
        ready = _mapping(ready_raw, "ready candidate membership")
        if set(ready) != {
            "requested_identity",
            "normalized_requested_identity",
            "canonical_repository",
            "pinned_tip",
        }:
            raise NominalPoolError("ready candidate membership schema is invalid")
        ready_requested = _nonempty_string(
            ready.get("requested_identity"), "ready candidate requested identity"
        )
        ready_normalized = _normalized_label(ready.get("normalized_requested_identity"))
        ready_canonical = _normalized_label(ready.get("canonical_repository"))
        ready_tip = _nonempty_string(ready.get("pinned_tip"), "ready candidate pinned tip")
        if (
            normalize_github_repository(ready_requested) != ready_normalized
            or ready_canonical != canonical_repository
            or _SHA1.fullmatch(ready_tip) is None
        ):
            raise NominalPoolError("ready candidate membership does not reconcile")
        requested_values.add(ready_requested)
    if requested_values:
        ordered_requested = sorted(
            requested_values,
            key=lambda item: (normalize_github_repository(item), item),
        )
        expected_requested = ordered_requested[0]
        if requested_identity != expected_requested:
            raise NominalPoolError(
                "candidate requested identity does not reconcile with membership"
            )
        expected_aliases = tuple(
            sorted(
                {
                    normalize_github_repository(value)
                    for value in ordered_requested
                    if normalize_github_repository(value)
                    not in {
                        normalize_github_repository(expected_requested),
                        canonical_repository,
                    }
                }
            )
        )
        if known_aliases != expected_aliases:
            raise NominalPoolError("candidate aliases do not reconcile with source provenance")
    elif requested_identity != canonical_repository:
        raise NominalPoolError("source-free candidate must use canonical requested identity")
    elif known_aliases:
        raise NominalPoolError("source-free candidate cannot have aliases")
    if not github_node_id:
        raise NominalPoolError("candidate identity lacks GitHub node identity")


def _validate_candidate_source_closure(manifest: Mapping[str, Any]) -> None:
    closure = code_provenance_from_payload(manifest.get("source_closure"))
    invocation = manifest.get("invocation_commit")
    executor = manifest.get("executor_role")
    bundle = manifest.get("source_closure_bundle_sha256")
    if (
        not isinstance(invocation, str)
        or _SHA1.fullmatch(invocation) is None
        or closure.executing_commit != invocation
        or closure.executing_repository_role != executor
        or closure.executed_source_bundle_sha256 != bundle
    ):
        raise NominalPoolError("candidate-label source closure does not reconcile")
    files = {item.path: item.sha256 for item in closure.executed_source_files}
    if set(files) != set(CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS):
        raise NominalPoolError("candidate-label source-closure inventory is not exact")
    bindings = {
        "configs/revision_v1/discovery_queries.yaml": "discovery_query_config_file_sha256",
        "configs/revision_v1/methodology.yaml": "methodology_sha256",
        "uv.lock": "dependency_lock_sha256",
    }
    for key in (*bindings.values(), "source_closure_bundle_sha256"):
        _sha256(_nonempty_string(manifest.get(key), key))
    if any(files[path] != manifest.get(key) for path, key in bindings.items()):
        raise NominalPoolError("candidate-label source/config/lock provenance does not reconcile")


def _validate_cross_closure(
    candidate_manifest: Mapping[str, Any], final_output_manifest_path: Path
) -> None:
    candidate_closure = code_provenance_from_payload(candidate_manifest.get("source_closure"))
    candidate_files = {item.path: item.sha256 for item in candidate_closure.executed_source_files}
    final_output = _mapping(
        json.loads(final_output_manifest_path.read_text(encoding="utf-8")),
        "final discovery output manifest",
    )
    source_manifest = _is_mapping_sequence(
        final_output.get("source_manifest"), "final discovery source manifest"
    )
    discovery_files = {
        _nonempty_string(row.get("path"), "discovery source path"): _sha256(
            _nonempty_string(row.get("sha256"), "discovery source hash")
        )
        for row in source_manifest
    }
    if not DISCOVERY_BINDING_SOURCE_PATHS.issubset(discovery_files) or any(
        candidate_files[path] != discovery_files[path] for path in DISCOVERY_BINDING_SOURCE_PATHS
    ):
        raise NominalPoolError("candidate and terminal-discovery source closures do not reconcile")


def _validated_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    members: list[zipfile.ZipInfo] = []
    seen: set[str] = set()
    for member in sorted(archive.infolist(), key=lambda item: item.filename):
        if member.is_dir():
            continue
        name = member.filename
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name:
            raise NominalPoolError(f"unsafe ZIP member name: {name}")
        if name in seen:
            raise NominalPoolError(f"duplicate ZIP member name: {name}")
        if member.flag_bits & 0x1:
            raise NominalPoolError(f"encrypted ZIP member is unsupported: {name}")
        seen.add(name)
        members.append(member)
    return members


def _iter_json_objects(handle: TextIO) -> Iterator[Mapping[str, Any]]:
    decoder = json.JSONDecoder()
    buffer = ""
    while True:
        chunk = handle.read(_READ_CHUNK)
        eof = chunk == ""
        buffer += chunk
        offset = 0
        while True:
            while offset < len(buffer) and buffer[offset].isspace():
                offset += 1
            if offset >= len(buffer):
                buffer = ""
                break
            try:
                value, end = decoder.raw_decode(buffer, offset)
            except json.JSONDecodeError:
                if eof:
                    raise
                buffer = buffer[offset:]
                break
            if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
                raise json.JSONDecodeError("top-level SBOM record is not an object", buffer, offset)
            yield value
            offset = end
        if eof:
            return


def _source_label(document: Mapping[str, Any]) -> tuple[tuple[str, ...], str | None, str]:
    sbom = document.get("sbom")
    if not isinstance(sbom, Mapping):
        return (), None, "UNRESOLVED"
    packages = sbom.get("packages")
    relationships = sbom.get("relationships")
    if not _is_sequence(packages) or not _is_sequence(relationships):
        return (), None, "UNRESOLVED"
    described_ids = {
        relation.get("relatedSpdxElement")
        for relation in relationships
        if isinstance(relation, Mapping)
        and relation.get("relationshipType") == "DESCRIBES"
        and isinstance(relation.get("relatedSpdxElement"), str)
    }
    raw_references = tuple(
        sorted(
            {
                reference
                for package in packages
                if isinstance(package, Mapping) and package.get("SPDXID") in described_ids
                for reference in _github_references(package)
            }
        )
    )
    normalized_label, status = normalize_source_references(raw_references)
    return raw_references, normalized_label, status


def normalize_source_references(references: Sequence[str]) -> tuple[str | None, str]:
    """Apply the frozen syntax-only source-label rule to raw references."""
    normalized: set[str] = set()
    for reference in references:
        try:
            normalized.add(_normalize_source_reference(reference))
        except ValueError:
            continue
    if len(normalized) == 1:
        return next(iter(normalized)), "RESOLVED"
    if len(normalized) > 1:
        return None, "AMBIGUOUS"
    return None, "UNRESOLVED"


def _is_structurally_valid_spdx(document: Mapping[str, Any]) -> bool:
    """Return whether the SPDX fields used by this construct are well formed.

    A parsed JSON object with no target PURL is valid negative evidence.  Missing
    or malformed SPDX collections and malformed contained records instead have
    unknown ecosystem scope and therefore trigger global incompleteness.
    """
    sbom = document.get("sbom")
    if not isinstance(sbom, Mapping):
        return False
    packages = sbom.get("packages")
    relationships = sbom.get("relationships")
    if not _is_sequence(packages) or not _is_sequence(relationships):
        return False
    for package in packages:
        if not isinstance(package, Mapping) or not isinstance(package.get("SPDXID"), str):
            return False
        if "externalRefs" not in package:
            continue
        external_refs = package.get("externalRefs")
        if not _is_sequence(external_refs):
            return False
        if any(
            not isinstance(external, Mapping)
            or not isinstance(external.get("referenceType"), str)
            or not isinstance(external.get("referenceLocator"), str)
            for external in external_refs
        ):
            return False
    return all(
        isinstance(relation, Mapping)
        and isinstance(relation.get("relationshipType"), str)
        and isinstance(relation.get("relatedSpdxElement"), str)
        for relation in relationships
    )


def _github_references(package: Mapping[str, Any]) -> Iterator[str]:
    location = package.get("downloadLocation")
    if isinstance(location, str) and "github.com" in location.lower():
        yield location
    external_refs = package.get("externalRefs")
    if not _is_sequence(external_refs):
        return
    for external in external_refs:
        if not isinstance(external, Mapping):
            continue
        locator = external.get("referenceLocator")
        if isinstance(locator, str) and locator.lower().startswith("pkg:github/"):
            yield locator


def _ecosystem_external_references(
    document: Mapping[str, Any],
) -> tuple[dict[str, str], ...]:
    sbom = document.get("sbom")
    if not isinstance(sbom, Mapping):
        return ()
    packages = sbom.get("packages")
    if not _is_sequence(packages):
        return ()
    references: set[tuple[str, str]] = set()
    for package in packages:
        if not isinstance(package, Mapping):
            continue
        external_refs = package.get("externalRefs")
        if not _is_sequence(external_refs):
            continue
        for external in external_refs:
            if not isinstance(external, Mapping):
                continue
            reference_type = external.get("referenceType")
            locator = external.get("referenceLocator")
            if isinstance(reference_type, str) and isinstance(locator, str):
                references.add((reference_type, locator))
    return tuple(
        {"referenceType": reference_type, "referenceLocator": locator}
        for reference_type, locator in sorted(references)
    )


def ecosystems_from_external_references(
    references: Sequence[Mapping[str, str]],
) -> tuple[str, ...]:
    """Apply the frozen exact PURL-type rule to raw SPDX external references."""
    ecosystems: set[str] = set()
    for external in references:
        reference_type = external.get("referenceType")
        locator = external.get("referenceLocator")
        if reference_type is None or locator is None or reference_type.lower() != "purl":
            continue
        purl_type = _valid_purl_type(locator)
        if purl_type in ECOSYSTEM_TYPES:
            ecosystems.add(ECOSYSTEM_TYPES[purl_type])
    return tuple(sorted(ecosystems))


def _write_parquet(table: pa.Table, destination: Path) -> None:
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
            version="2.6",
        )
        os.replace(temporary_path, destination)
        destination.chmod(0o644)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _mapping(value: object, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise NominalPoolError(f"{location} must be a string-keyed mapping")
    return cast(Mapping[str, Any], value)


def _is_sequence(value: object) -> TypeGuard[Sequence[Any]]:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _nonempty_string(value: object, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NominalPoolError(f"{location} must be a non-empty string")
    return value.strip()


def _sha256(value: str) -> str:
    normalized = value.lower()
    if _SHA256.fullmatch(normalized) is None:
        raise NominalPoolError("expected a lowercase SHA-256")
    return normalized


def _normalized_label(value: object) -> str:
    label = _nonempty_string(value, "normalized repository label")
    try:
        normalized = normalize_github_repository(label)
    except ValueError as error:
        raise NominalPoolError(f"invalid normalized repository label: {label}") from error
    if normalized != label:
        raise NominalPoolError(f"repository label is not syntactically normalized: {label}")
    return label


def _normalize_source_reference(value: str) -> str:
    candidate = value
    if candidate.lower().startswith("pkg:github/"):
        candidate = candidate[len("pkg:github/") :].split("@", 1)[0].split("?", 1)[0]
    return normalize_github_repository(candidate)


def _valid_purl_type(value: str) -> str | None:
    locator = value.strip()
    if locator != value or any(character.isspace() for character in locator):
        return None
    if not locator.startswith("pkg:"):
        return None
    body = locator[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    purl_type, package = body.split("/", 1)
    if not purl_type or not package:
        return None
    package_without_version = package.rsplit("@", 1)[0] if "@" in package else package
    if not package_without_version or any(not part for part in package_without_version.split("/")):
        return None
    return purl_type


def candidate_label_id(
    *,
    candidate_record_id: str,
    candidate_label: str,
    normalized_candidate_label: str,
    label_class: str,
    candidate_source_provenance_json: str,
) -> str:
    """Return the frozen content-addressed identifier for one candidate-label row."""
    payload = {
        "candidate_record_id": candidate_record_id,
        "candidate_label": candidate_label,
        "normalized_candidate_label": normalized_candidate_label,
        "label_class": label_class,
        "candidate_source_provenance_json": candidate_source_provenance_json,
    }
    return hashlib.sha256(_canonical_json(payload).encode()).hexdigest()


def candidate_record_id(
    *,
    github_node_id: str,
    requested_identity: str,
    normalized_requested_identity: str,
    known_aliases: Sequence[str],
    canonical_repository: str,
    candidate_source_provenance_json: str,
) -> str:
    """Return the content identity of one authenticated candidate identity row."""
    payload = {
        "github_node_id": github_node_id,
        "requested_identity": requested_identity,
        "normalized_requested_identity": normalized_requested_identity,
        "known_aliases": list(known_aliases),
        "canonical_repository": canonical_repository,
        "candidate_source_provenance_json": candidate_source_provenance_json,
    }
    return hashlib.sha256(_canonical_json(payload).encode()).hexdigest()


def _is_string_sequence_json(value: object, location: str) -> tuple[str, ...]:
    parsed = json.loads(_nonempty_string(value, location))
    if not _is_sequence(parsed) or any(not isinstance(item, str) for item in parsed):
        raise NominalPoolError(f"{location} must be a JSON string sequence")
    return tuple(cast(str, item) for item in parsed)


def _is_mapping_sequence(value: object, location: str) -> tuple[Mapping[str, Any], ...]:
    if not _is_sequence(value) or any(not isinstance(item, Mapping) for item in value):
        raise NominalPoolError(f"{location} must be a mapping sequence")
    return tuple(cast(Mapping[str, Any], item) for item in value)


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_manifest(value: object) -> str:
    return hashlib.sha256((_canonical_json(value) + "\n").encode()).hexdigest()


def _validated_source_manifest_hash(value: Sequence[Any]) -> str:
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in value:
        if not isinstance(raw, Mapping) or set(raw) != {"path", "sha256"}:
            raise NominalPoolError("terminal discovery source manifest is invalid")
        path = raw.get("path")
        digest = raw.get("sha256")
        if (
            not isinstance(path, str)
            or not path
            or PurePosixPath(path).is_absolute()
            or ".." in PurePosixPath(path).parts
            or path in seen
            or not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
        ):
            raise NominalPoolError("terminal discovery source manifest is invalid")
        seen.add(path)
        rows.append({"path": path, "sha256": digest})
    if rows != sorted(rows, key=lambda row: row["path"]):
        raise NominalPoolError("terminal discovery source manifest is not canonical")
    return _sha256_manifest(rows)


def _schema_payload(schema: pa.Schema) -> list[dict[str, object]]:
    return [
        {"name": field.name, "type": str(field.type), "nullable": field.nullable}
        for field in schema
    ]


def output_manifest_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
