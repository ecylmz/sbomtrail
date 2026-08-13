from __future__ import annotations

import hashlib
import json
import zipfile
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import pytest
import yaml

from sbomtrail.io import sha256_file
from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_outputs import (
    CANDIDATE_IDENTITY_SCHEMA as DISCOVERY_CANDIDATE_IDENTITY_SCHEMA,
)
from sbomtrail.revision.nominal_pool import (
    CANDIDATE_IDENTITY_SCHEMA,
    CANDIDATE_LABEL_SCHEMA,
    CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS,
    DISCOVERY_BINDING_SOURCE_PATHS,
    EXCLUSION_OUTPUT,
    NOMINAL_POOL_SOURCE_CLOSURE_PATHS,
    PAIR_OUTPUT,
    SOURCE_EVIDENCE_OUTPUT,
    NominalPoolError,
    NominalPoolOutputs,
    build_candidate_label_ledger,
    candidate_label_id,
    candidate_record_id,
    load_authenticated_candidate_labels,
    load_frozen_nominal_pool_source,
    materialize_nominal_pool,
)
from sbomtrail.revision.repository_acquisition import CodeProvenance, SourceFileHash

CODE_COMMIT = "a" * 40
DISCOVERY_CONFIG = load_discovery_config(
    Path("configs/revision_v1/discovery_queries.yaml")
)


@pytest.fixture(autouse=True)
def _authenticated_terminal_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> list[dict[str, object]]:
    calls: list[dict[str, object]] = []

    def validate(**kwargs: object) -> SimpleNamespace:
        calls.append(dict(kwargs))
        composite = kwargs["composite_manifest"]
        assert isinstance(composite, Path)
        return SimpleNamespace(manifest_sha256=sha256_file(composite))

    monkeypatch.setattr(
        "sbomtrail.revision.reverse_composite.validate_fixed_point_composite",
        validate,
    )
    return calls


def test_candidate_identity_schema_matches_final_discovery_writer() -> None:
    assert CANDIDATE_IDENTITY_SCHEMA.equals(
        DISCOVERY_CANDIDATE_IDENTITY_SCHEMA, check_metadata=False
    )


def _candidate_hash(path: str) -> str:
    return hashlib.sha256(f"candidate-source:{path}".encode()).hexdigest()


def _candidate_provenance() -> CodeProvenance:
    hashes = {path: _candidate_hash(path) for path in CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS}
    files = tuple(SourceFileHash(path, digest) for path, digest in sorted(hashes.items()))
    bundle = hashlib.sha256(
        json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ).hexdigest()
    return CodeProvenance(
        3, "private_research_workspace", CODE_COMMIT, files, bundle, CODE_COMMIT, None
    )


def _provenance(
    *,
    source_registry_sha256: str = "b" * 64,
    methodology_sha256: str = "d" * 64,
    dependency_lock_sha256: str = "c" * 64,
) -> CodeProvenance:
    hashes = {path: "e" * 64 for path in NOMINAL_POOL_SOURCE_CLOSURE_PATHS}
    hashes["data_sources.yaml"] = source_registry_sha256
    hashes["configs/revision_v1/methodology.yaml"] = methodology_sha256
    hashes["uv.lock"] = dependency_lock_sha256
    files = tuple(SourceFileHash(path, digest) for path, digest in sorted(hashes.items()))
    bundle = hashlib.sha256(
        json.dumps(
            hashes,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    ).hexdigest()
    return CodeProvenance(
        3, "private_research_workspace", CODE_COMMIT, files, bundle, CODE_COMMIT, None
    )


def _document(
    repository: str | None,
    *purl_types: str,
    second_repository: str | None = None,
    purl_reference_type: str = "purl",
) -> dict[str, object]:
    root_refs: list[dict[str, str]] = []
    for value in (repository, second_repository):
        if value is not None:
            root_refs.append(
                {
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:github/{value}@deadbeef",
                }
            )
    packages: list[dict[str, object]] = [
        {"SPDXID": "SPDXRef-root", "downloadLocation": "NOASSERTION", "externalRefs": root_refs}
    ]
    packages.extend(
        {
            "SPDXID": f"SPDXRef-dependency-{index}",
            "externalRefs": [
                {
                    "referenceType": purl_reference_type,
                    "referenceLocator": f"pkg:{purl_type}/example/package@1.0.0",
                }
            ],
        }
        for index, purl_type in enumerate(purl_types)
    )
    return {
        "sbom": {
            "packages": packages,
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relatedSpdxElement": "SPDXRef-root",
                    "relationshipType": "DESCRIBES",
                }
            ],
        }
    }


def _fixture_registry(tmp_path: Path, archive: Path, *, sha256: str | None = None) -> Path:
    registry = {
        "schema_version": 1,
        "sources": [
            {
                "id": "github-100k-sboms",
                "canonical_name": "fixture",
                "mandatory": True,
                "source_type": "researcher_generated_sbom_snapshot",
                "intended_roles": ["outcome_blind_ecosystem_feasibility"],
                "prohibited_uses": ["treatment_assignment"],
                "unit_of_observation": "repository_snapshot",
                "repository_identifier_fields": ["repository_name"],
                "known_limitations": [],
                "verification_status": "verified_primary_source",
                "acquisition_status": "acquired_full",
                "local_path": str(archive.parent),
                "artifacts": [
                    {
                        "id": "dataset",
                        "url": "https://example.invalid/dataset.zip",
                        "local_name": archive.name,
                        "expected_size_bytes": archive.stat().st_size,
                        "expected_sha256": sha256 or sha256_file(archive),
                        "role": "full_researcher_generated_snapshot",
                    }
                ],
            }
        ],
    }
    path = tmp_path / "data_sources.yaml"
    path.write_text(yaml.safe_dump(registry, sort_keys=False), encoding="utf-8")
    return path


def _write_zip(path: Path, members: dict[str, str]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)


def _candidate_inputs(
    tmp_path: Path, labels: list[tuple[str, str]]
) -> tuple[Path, Path, Path, Path]:
    ledger = tmp_path / "candidate/candidate_labels.parquet"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for index, (label, label_class) in enumerate(labels):
        provenance = json.dumps({"fixture": index}, sort_keys=True, separators=(",", ":"))
        record_id = f"candidate-{index}"
        rows.append(
            {
                "candidate_label_id": candidate_label_id(
                    candidate_record_id=record_id,
                    candidate_label=label,
                    normalized_candidate_label=label.lower(),
                    label_class=label_class,
                    candidate_source_provenance_json=provenance,
                ),
                "candidate_record_id": record_id,
                "candidate_label": label,
                "normalized_candidate_label": label.lower(),
                "label_class": label_class,
                "candidate_source_provenance_json": provenance,
            }
        )
    pq.write_table(
        pa.Table.from_pylist(rows, schema=CANDIDATE_LABEL_SCHEMA),
        ledger,
        compression="zstd",
        use_dictionary=False,
        write_statistics=True,
        version="2.6",
    )
    manifest = ledger.parent / "manifest.json"
    source_hashes = {
        path: hashlib.sha256(f"candidate-source:{path}".encode()).hexdigest()
        for path in CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS
    }
    methodology_hash = source_hashes["configs/revision_v1/methodology.yaml"]
    query_config_hash = source_hashes["configs/revision_v1/discovery_queries.yaml"]
    dependency_hash = source_hashes["uv.lock"]
    source_files = tuple(
        SourceFileHash(path, digest) for path, digest in sorted(source_hashes.items())
    )
    source_bundle = hashlib.sha256(
        json.dumps(source_hashes, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ).hexdigest()
    candidate_provenance = CodeProvenance(
        3,
        "private_research_workspace",
        CODE_COMMIT,
        source_files,
        source_bundle,
        CODE_COMMIT,
        None,
    )
    terminal_source_manifest = [
        {"path": path, "sha256": source_hashes[path]}
        for path in sorted(DISCOVERY_BINDING_SOURCE_PATHS)
    ]
    source_tree_hash = hashlib.sha256(
        (
            json.dumps(terminal_source_manifest, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
    ).hexdigest()
    static_run_hash = "7" * 64
    discovery_config_hash = query_config_hash
    composite = tmp_path / "discovery-evidence/composite.json"
    composite.parent.mkdir(parents=True, exist_ok=True)
    composite_identity = composite.parent / "outputs/candidate_identities.parquet"
    composite_identity.parent.mkdir(parents=True, exist_ok=True)
    composite_identity.write_bytes(b"fixture-candidate-identities\n")
    composite.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "DISCOVERY_FIXED_POINT",
                "static_run": {"path": "static.json", "sha256": static_run_hash},
                "ready_source_snapshot": {"path": "ready.json", "sha256": "1" * 64},
                "initial_repository_snapshot": {
                    "path": "initial-repositories.json",
                    "sha256": "5" * 64,
                },
                "ref_resolution_ledger": {
                    "path": "ref-resolutions/ledger.json",
                    "sha256": "6" * 64,
                },
                "seed_manifest": {"path": "seed.json", "sha256": "2" * 64},
                "iterations": [],
                "terminal_coordinate_sha256": "3" * 64,
                "outputs": {
                    "candidate_identities.parquet": {
                        "path": "outputs/candidate_identities.parquet",
                        "sha256": sha256_file(composite_identity),
                    }
                },
                "source_manifest": terminal_source_manifest,
                "source_tree_sha256": source_tree_hash,
                "invocation": {"path": "invocation.json", "sha256": "4" * 64},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    final_output_manifest = tmp_path / "final-discovery/manifest.json"
    final_output_manifest.parent.mkdir(parents=True, exist_ok=True)
    final_outputs = {
        "candidate_identities.parquet": b"fixture-candidate-identities\n",
        "discovery_overlap.parquet": b"fixture-overlap\n",
        "discovery_yield.parquet": b"fixture-yield\n",
        "query_completeness.parquet": b"fixture-completeness\n",
        "recall_membership.parquet": b"fixture-membership\n",
    }
    final_hashes = {}
    for name, content in final_outputs.items():
        output = final_output_manifest.parent / name
        output.write_bytes(content)
        final_hashes[name] = sha256_file(output)
    final_output_manifest.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "status": "DISCOVERY_FIXED_POINT",
                "composite_manifest_sha256": sha256_file(composite),
                "run_manifest_sha256": static_run_hash,
                "discovery_config_sha256": discovery_config_hash,
                "source_tree_sha256": source_tree_hash,
                "source_manifest": terminal_source_manifest,
                "run_id": "fixture-discovery",
                "static_query_count": 62,
                "dynamic_query_count": 0,
                "iteration_count": 0,
                "unique_repository_count": 1,
                "unique_blob_count": 1,
                "outputs": final_hashes,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "status": "COMPLETE",
                "unit": "unique_normalized_candidate_repository_label",
                "scope": "complete_revised_primary_verification_universe",
                "id_rule": "sha256_canonical_json_candidate_label_row_v1",
                "row_count": len(rows),
                "label_class_counts": dict(
                    sorted(Counter(row["label_class"] for row in rows).items())
                ),
                "outputs_sha256": {ledger.name: sha256_file(ledger)},
                "discovery_binding": {
                    "status": "DISCOVERY_FIXED_POINT",
                    "terminal_composite_sha256": sha256_file(composite),
                    "final_candidate_output_manifest_sha256": sha256_file(final_output_manifest),
                    "static_run_manifest_sha256": static_run_hash,
                    "discovery_config_sha256": discovery_config_hash,
                    "source_tree_sha256": source_tree_hash,
                },
                "invocation_commit": CODE_COMMIT,
                "executor_role": "private_research_workspace",
                "dependency_lock_sha256": dependency_hash,
                "methodology_sha256": methodology_hash,
                "discovery_query_config_file_sha256": query_config_hash,
                "source_closure": candidate_provenance.payload(),
                "source_closure_bundle_sha256": source_bundle,
                "outcome_data_used": False,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return ledger, manifest, composite, final_output_manifest


def _bind_candidate_identity(
    *,
    composite: Path,
    final_manifest: Path,
    source_provenance: Mapping[str, object],
    requested_identity: str = "Owner/Repo",
    canonical_repository: str = "owner/repo",
    known_aliases: tuple[str, ...] = (),
) -> Path:
    identity = final_manifest.parent / "candidate_identities.parquet"
    provenance_json = json.dumps(source_provenance, sort_keys=True, separators=(",", ":"))
    normalized_requested = requested_identity.lower()
    record_id = candidate_record_id(
        github_node_id="R_NODE",
        requested_identity=requested_identity,
        normalized_requested_identity=normalized_requested,
        known_aliases=known_aliases,
        canonical_repository=canonical_repository,
        candidate_source_provenance_json=provenance_json,
    )
    pq.write_table(
        pa.Table.from_pylist(
            [
                {
                    "candidate_record_id": record_id,
                    "github_node_id": "R_NODE",
                    "requested_identity": requested_identity,
                    "normalized_requested_identity": normalized_requested,
                    "known_aliases_json": json.dumps(known_aliases, separators=(",", ":")),
                    "canonical_repository": canonical_repository,
                    "candidate_source_provenance_json": provenance_json,
                }
            ],
            schema=CANDIDATE_IDENTITY_SCHEMA,
        ),
        identity,
    )
    composite_identity = composite.parent / "outputs/candidate_identities.parquet"
    composite_identity.write_bytes(identity.read_bytes())
    composite_payload = json.loads(composite.read_text())
    composite_payload["outputs"]["candidate_identities.parquet"]["sha256"] = sha256_file(
        composite_identity
    )
    composite.write_text(json.dumps(composite_payload, sort_keys=True) + "\n")
    final = json.loads(final_manifest.read_text())
    final["outputs"][identity.name] = sha256_file(identity)
    final["composite_manifest_sha256"] = sha256_file(composite)
    final_manifest.write_text(json.dumps(final, sort_keys=True) + "\n")
    return identity


def _run(
    tmp_path: Path,
    archive: Path,
    labels: list[tuple[str, str]],
    name: str = "output",
) -> NominalPoolOutputs:
    registry = _fixture_registry(tmp_path, archive)
    ledger, candidate_manifest, composite, final_output_manifest = _candidate_inputs(
        tmp_path, labels
    )
    source = load_frozen_nominal_pool_source(registry)
    return materialize_nominal_pool(
        source=source,
        candidate_label_ledger=ledger,
        candidate_label_manifest=candidate_manifest,
        terminal_discovery_composite=composite,
        final_candidate_output_manifest=final_output_manifest,
        output_directory=tmp_path / name,
        run_id="fixture-run",
        code_provenance=_provenance(source_registry_sha256=source.registry_sha256),
        dependency_lock_sha256="c" * 64,
        methodology_sha256="d" * 64,
    )


def test_exact_candidate_labels_are_excluded_and_evidenced(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(
        archive,
        {
            "a.json": json.dumps(
                _document("Owner/Repo", "npm", "pypi", "npm", purl_reference_type="PURL")
            )
            + "\n"
            + json.dumps(_document("owner/repo", "npm")),
            "b.json": json.dumps(_document("Other/Project", "maven")),
        },
    )
    outputs = _run(tmp_path, archive, [("owner/repo", "canonical")])
    assert pq.read_table(outputs.pairs).to_pylist() == [
        {
            "source_id": "github-100k-sboms",
            "normalized_source_repository_label": "other/project",
            "ecosystem": "Maven",
            "source_document_count": 1,
        }
    ]
    exclusions = pq.read_table(outputs.exclusions).to_pylist()
    observed_exclusions = [
        (row["normalized_source_repository_label"], row["ecosystem"]) for row in exclusions
    ]
    assert observed_exclusions == [
        ("owner/repo", "PyPI"),
        ("owner/repo", "npm"),
    ]
    assert all(row["candidate_label_class"] == "canonical" for row in exclusions)
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["unit"] == (
        "unique_normalized_source_labels_without_an_exact_candidate_label_match"
    )
    assert manifest["source_unit"] == "unique_normalized_source_repository_label_ecosystem_pair"
    assert manifest["ecosystem_completeness"]["npm"]["raw_unique_source_label_pairs"] == 1
    assert manifest["ecosystem_completeness"]["npm"]["unmatched_unique_source_label_pairs"] == 0
    assert set(manifest["outputs_sha256"]) == {
        PAIR_OUTPUT,
        SOURCE_EVIDENCE_OUTPUT,
        EXCLUSION_OUTPUT,
    }
    evidence = pq.read_table(outputs.source_evidence).to_pylist()
    assert evidence[0]["source_document_id"] == "a.json#1"
    assert "Owner/Repo" in evidence[0]["raw_source_repository_references_json"]


def test_outputs_are_byte_deterministic(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"a.json": json.dumps(_document("owner/repo", "npm"))})
    first = _run(tmp_path, archive, [], "output-a")
    second = _run(tmp_path, archive, [], "output-b")
    for left, right in (
        (first.pairs, second.pairs),
        (first.source_evidence, second.source_evidence),
        (first.exclusions, second.exclusions),
        (first.manifest, second.manifest),
    ):
        assert left.read_bytes() == right.read_bytes()


def test_candidate_label_producer_derives_all_classes_deterministically(
    tmp_path: Path,
) -> None:
    _, _, composite, final_manifest = _candidate_inputs(tmp_path, [])
    source_provenance = {
        "recall_memberships": [
            {
                "query_id": "q1",
                "channel": "search",
                "partition_id": "q1:size-0-0",
                "requested_identity": "Owner/Repo",
                "path": ".github/workflows/sbom.yml",
                "blob_sha": "a" * 40,
                "repository_database_id": 1,
                "retrieval_stage": "static",
                "iteration": None,
            },
            {
                "query_id": "q2",
                "channel": "search",
                "partition_id": "q2:size-0-0",
                "requested_identity": "Zold/Repo",
                "path": ".github/workflows/sbom.yml",
                "blob_sha": "b" * 40,
                "repository_database_id": 1,
                "retrieval_stage": "static",
                "iteration": None,
            },
        ],
        "ready_source_membership": None,
    }
    aliases = ("zold/repo",)
    identity = _bind_candidate_identity(
        composite=composite,
        final_manifest=final_manifest,
        source_provenance=source_provenance,
        requested_identity="Owner/Repo",
        canonical_repository="new/repo",
        known_aliases=aliases,
    )
    provenance = _candidate_provenance()
    ledger_a, manifest_a = build_candidate_label_ledger(
        candidate_identity_ledger=identity,
        terminal_discovery_composite=composite,
        final_candidate_output_manifest=final_manifest,
        output_directory=tmp_path / "labels-a",
        code_provenance=provenance,
        dependency_lock_sha256=_candidate_hash("uv.lock"),
        methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
        discovery_query_config_file_sha256=_candidate_hash(
            "configs/revision_v1/discovery_queries.yaml"
        ),
        discovery_config=DISCOVERY_CONFIG,
        repository_root=Path.cwd(),
    )
    ledger_b, manifest_b = build_candidate_label_ledger(
        candidate_identity_ledger=identity,
        terminal_discovery_composite=composite,
        final_candidate_output_manifest=final_manifest,
        output_directory=tmp_path / "labels-b",
        code_provenance=provenance,
        dependency_lock_sha256=_candidate_hash("uv.lock"),
        methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
        discovery_query_config_file_sha256=_candidate_hash(
            "configs/revision_v1/discovery_queries.yaml"
        ),
        discovery_config=DISCOVERY_CONFIG,
        repository_root=Path.cwd(),
    )
    assert {row["label_class"] for row in pq.read_table(ledger_a).to_pylist()} == {
        "requested",
        "normalized_requested",
        "known_alias",
        "canonical",
    }
    assert ledger_a.read_bytes() == ledger_b.read_bytes()
    assert manifest_a.read_bytes() == manifest_b.read_bytes()


@pytest.mark.parametrize(
    ("source_class", "source_provenance"),
    [
        (
            "ready",
            {
                "recall_memberships": [],
                "ready_source_membership": {
                    "requested_identity": "Owner/Repo",
                    "normalized_requested_identity": "owner/repo",
                    "canonical_repository": "owner/repo",
                    "pinned_tip": "c" * 40,
                },
            },
        ),
        (
            "static",
            {
                "recall_memberships": [
                    {
                        "query_id": "static-query",
                        "channel": "workflow_search",
                        "partition_id": "static-query:unpartitioned",
                        "requested_identity": "Owner/Repo",
                        "path": ".github/workflows/sbom.yml",
                        "blob_sha": "a" * 40,
                        "repository_database_id": 1,
                        "retrieval_stage": "static",
                        "iteration": None,
                    }
                ],
                "ready_source_membership": None,
            },
        ),
        (
            "dynamic",
            {
                "recall_memberships": [
                    {
                        "query_id": "dynamic-query",
                        "channel": "reverse_external_coordinate",
                        "partition_id": "dynamic-query:unpartitioned",
                        "requested_identity": "Owner/Repo",
                        "path": ".github/workflows/caller.yml",
                        "blob_sha": "b" * 40,
                        "repository_database_id": 1,
                        "retrieval_stage": "dynamic",
                        "iteration": 2,
                    }
                ],
                "ready_source_membership": None,
            },
        ),
    ],
)
def test_candidate_label_producer_accepts_each_authenticated_source_class(
    tmp_path: Path,
    source_class: str,
    source_provenance: dict[str, object],
    _authenticated_terminal_replay: list[dict[str, object]],
) -> None:
    _, _, composite, final_manifest = _candidate_inputs(tmp_path, [])
    identity = _bind_candidate_identity(
        composite=composite,
        final_manifest=final_manifest,
        source_provenance=source_provenance,
    )
    ledger, _ = build_candidate_label_ledger(
        candidate_identity_ledger=identity,
        terminal_discovery_composite=composite,
        final_candidate_output_manifest=final_manifest,
        output_directory=tmp_path / f"labels-{source_class}",
        code_provenance=_candidate_provenance(),
        dependency_lock_sha256=_candidate_hash("uv.lock"),
        methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
        discovery_query_config_file_sha256=_candidate_hash(
            "configs/revision_v1/discovery_queries.yaml"
        ),
        discovery_config=DISCOVERY_CONFIG,
        repository_root=Path.cwd(),
    )
    assert pq.read_table(ledger).num_rows == 3
    assert len(_authenticated_terminal_replay) == 1
    assert _authenticated_terminal_replay[0]["base_config"] is DISCOVERY_CONFIG


@pytest.mark.parametrize(
    "source_provenance",
    [
        {
            "recall_memberships": [],
            "ready_source_membership": {
                "requested_identity": "Owner/Repo",
                "normalized_requested_identity": "owner/repo",
                "canonical_repository": "other/repo",
                "pinned_tip": "c" * 40,
            },
        },
        {
            "recall_memberships": [
                {
                    "query_id": "static-query",
                    "channel": "workflow_search",
                    "partition_id": "static-query:unpartitioned",
                    "requested_identity": "Owner/Repo",
                    "path": ".github/workflows/sbom.yml",
                    "blob_sha": "a" * 40,
                    "repository_database_id": 1,
                    "retrieval_stage": "static",
                    "iteration": 1,
                }
            ],
            "ready_source_membership": None,
        },
        {
            "recall_memberships": [
                {
                    "query_id": "dynamic-query",
                    "channel": "workflow_search",
                    "partition_id": "dynamic-query:unpartitioned",
                    "requested_identity": "Owner/Repo",
                    "path": ".github/workflows/caller.yml",
                    "blob_sha": "b" * 40,
                    "repository_database_id": 1,
                    "retrieval_stage": "dynamic",
                    "iteration": 2,
                }
            ],
            "ready_source_membership": None,
        },
    ],
)
def test_candidate_label_producer_rejects_mismatched_source_class_provenance(
    tmp_path: Path,
    source_provenance: dict[str, object],
) -> None:
    _, _, composite, final_manifest = _candidate_inputs(tmp_path, [])
    identity = _bind_candidate_identity(
        composite=composite,
        final_manifest=final_manifest,
        source_provenance=source_provenance,
    )
    with pytest.raises(NominalPoolError, match="candidate membership|provenance"):
        build_candidate_label_ledger(
            candidate_identity_ledger=identity,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_manifest,
            output_directory=tmp_path / "invalid-provenance-labels",
            code_provenance=_candidate_provenance(),
            dependency_lock_sha256=_candidate_hash("uv.lock"),
            methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
            discovery_query_config_file_sha256=_candidate_hash(
                "configs/revision_v1/discovery_queries.yaml"
            ),
            discovery_config=DISCOVERY_CONFIG,
            repository_root=Path.cwd(),
        )


def test_candidate_label_producer_rejects_identity_not_in_terminal_outputs(
    tmp_path: Path,
) -> None:
    _, _, composite, final_manifest = _candidate_inputs(tmp_path, [])
    identity = final_manifest.parent / "candidate_identities.parquet"
    pq.write_table(pa.Table.from_pylist([], schema=CANDIDATE_IDENTITY_SCHEMA), identity)
    with pytest.raises(NominalPoolError, match="not authenticated by final discovery output"):
        build_candidate_label_ledger(
            candidate_identity_ledger=identity,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_manifest,
            output_directory=tmp_path / "unbound-labels",
            code_provenance=_candidate_provenance(),
            dependency_lock_sha256=_candidate_hash("uv.lock"),
            methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
            discovery_query_config_file_sha256=_candidate_hash(
                "configs/revision_v1/discovery_queries.yaml"
            ),
            discovery_config=DISCOVERY_CONFIG,
            repository_root=Path.cwd(),
        )


def test_candidate_label_producer_requires_exact_sibling_identity_filename(
    tmp_path: Path,
) -> None:
    _, _, composite, final_manifest = _candidate_inputs(tmp_path, [])
    renamed = final_manifest.parent / "renamed_candidate_identities.parquet"
    pq.write_table(pa.Table.from_pylist([], schema=CANDIDATE_IDENTITY_SCHEMA), renamed)
    final = json.loads(final_manifest.read_text())
    final["outputs"][renamed.name] = sha256_file(renamed)
    final_manifest.write_text(json.dumps(final, sort_keys=True) + "\n")
    with pytest.raises(NominalPoolError, match="exact sibling candidate_identities.parquet"):
        build_candidate_label_ledger(
            candidate_identity_ledger=renamed,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_manifest,
            output_directory=tmp_path / "renamed-labels",
            code_provenance=_candidate_provenance(),
            dependency_lock_sha256=_candidate_hash("uv.lock"),
            methodology_sha256=_candidate_hash("configs/revision_v1/methodology.yaml"),
            discovery_query_config_file_sha256=_candidate_hash(
                "configs/revision_v1/discovery_queries.yaml"
            ),
            discovery_config=DISCOVERY_CONFIG,
            repository_root=Path.cwd(),
        )


def test_rehashed_final_candidate_identity_must_match_terminal_composite(
    tmp_path: Path,
) -> None:
    ledger, candidate_manifest, composite, final_manifest = _candidate_inputs(
        tmp_path, [("owner/repo", "canonical")]
    )
    identity = final_manifest.parent / "candidate_identities.parquet"
    identity.write_bytes(b"rehashed-but-not-terminal-candidate-identities\n")
    final = json.loads(final_manifest.read_text())
    final["outputs"][identity.name] = sha256_file(identity)
    final_manifest.write_text(json.dumps(final, sort_keys=True) + "\n")
    candidate = json.loads(candidate_manifest.read_text())
    candidate["discovery_binding"]["final_candidate_output_manifest_sha256"] = sha256_file(
        final_manifest
    )
    candidate_manifest.write_text(json.dumps(candidate, sort_keys=True) + "\n")
    with pytest.raises(
        NominalPoolError,
        match="terminal composite and final discovery candidate identities do not reconcile",
    ):
        load_authenticated_candidate_labels(
            ledger,
            candidate_manifest,
            composite,
            final_manifest,
        )


def test_completeness_is_ecosystem_specific_after_purl_detection(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(
        archive,
        {
            "a.json": json.dumps(_document(None, "npm")),
            "b.json": json.dumps(_document("owner/pypi", "pypi")),
            "c.json": json.dumps(_document(None, "golang")),
        },
    )
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["status"] == "PARTIALLY_COMPLETE"
    assert manifest["global_counts"]["documents_without_target_ecosystem"] == 1
    assert manifest["ecosystem_completeness"]["npm"]["status"] == "INCOMPLETE"
    assert manifest["ecosystem_completeness"]["npm"]["unresolved_repository_label_documents"] == 1
    assert manifest["ecosystem_completeness"]["Maven"]["status"] == "COMPLETE"
    assert manifest["ecosystem_completeness"]["PyPI"]["status"] == "COMPLETE"


def test_malformed_member_makes_every_ecosystem_incomplete(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"bad.json": "{not-json"})
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["global_counts"]["malformed_members"] == 1
    assert manifest["global_counts"]["malformed_documents"] == 1
    assert {row["status"] for row in manifest["ecosystem_completeness"].values()} == {"INCOMPLETE"}


def test_structurally_malformed_spdx_makes_every_ecosystem_incomplete(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "dataset.zip"
    malformed = _document("owner/repo", "npm")
    malformed["sbom"]["packages"] = "not-a-package-sequence"  # type: ignore[index]
    _write_zip(archive, {"bad-structure.json": json.dumps(malformed)})
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["global_counts"]["documents_seen"] == 1
    assert manifest["global_counts"]["malformed_documents"] == 1
    assert manifest["global_counts"]["documents_without_target_ecosystem"] == 0
    assert {row["status"] for row in manifest["ecosystem_completeness"].values()} == {"INCOMPLETE"}
    evidence = pq.read_table(outputs.source_evidence).to_pylist()
    assert evidence[0]["label_parse_status"] == "STRUCTURALLY_MALFORMED"


def test_empty_archive_cannot_be_complete(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {})
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["status"] == "INCOMPLETE"
    assert manifest["global_counts"]["archive_members"] == 0
    assert manifest["global_counts"]["documents_seen"] == 0
    assert {row["status"] for row in manifest["ecosystem_completeness"].values()} == {"INCOMPLETE"}


def test_ecosystem_evidence_requires_reference_type_purl(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    invalid_locator = _document("owner/invalid", "npm")
    invalid_locator["sbom"]["packages"][1]["externalRefs"][0][  # type: ignore[index]
        "referenceLocator"
    ] = "pkg:npm/"
    uppercase_type = _document("owner/uppercase", "NPM")
    uppercase_scheme = _document("owner/scheme", "npm")
    uppercase_scheme["sbom"]["packages"][1]["externalRefs"][0][  # type: ignore[index]
        "referenceLocator"
    ] = "PKG:npm/example/package@1.0.0"
    _write_zip(
        archive,
        {
            "a.json": json.dumps(_document("owner/repo", "npm", purl_reference_type="OTHER")),
            "b.json": json.dumps(invalid_locator),
            "c.json": json.dumps(uppercase_type),
            "d.json": json.dumps(uppercase_scheme),
        },
    )
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["global_counts"]["documents_without_target_ecosystem"] == 4
    assert pq.read_table(outputs.pairs).num_rows == 0


def test_candidate_manifest_and_arrow_schema_are_fail_closed(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"a.json": json.dumps(_document("owner/repo", "npm"))})
    registry = _fixture_registry(tmp_path, archive)
    source = load_frozen_nominal_pool_source(registry)
    ledger, manifest_path, composite, final_output_manifest = _candidate_inputs(
        tmp_path, [("owner/repo", "canonical")]
    )
    manifest = json.loads(manifest_path.read_text())
    manifest["status"] = "INCOMPLETE"
    manifest_path.write_text(json.dumps(manifest) + "\n")
    with pytest.raises(NominalPoolError, match="completeness/unit/scope"):
        materialize_nominal_pool(
            source=source,
            candidate_label_ledger=ledger,
            candidate_label_manifest=manifest_path,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_output_manifest,
            output_directory=tmp_path / "output",
            run_id="fixture-run",
            code_provenance=_provenance(source_registry_sha256=source.registry_sha256),
            dependency_lock_sha256="c" * 64,
            methodology_sha256="d" * 64,
        )


def test_self_declared_candidate_manifest_without_discovery_binding_is_rejected(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"a.json": json.dumps(_document("owner/repo", "npm"))})
    registry = _fixture_registry(tmp_path, archive)
    source = load_frozen_nominal_pool_source(registry)
    ledger, manifest_path, composite, final_output_manifest = _candidate_inputs(
        tmp_path, [("owner/repo", "canonical")]
    )
    manifest = json.loads(manifest_path.read_text())
    del manifest["discovery_binding"]
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
    with pytest.raises(NominalPoolError, match="schema is not exact"):
        materialize_nominal_pool(
            source=source,
            candidate_label_ledger=ledger,
            candidate_label_manifest=manifest_path,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_output_manifest,
            output_directory=tmp_path / "output-unbound",
            run_id="fixture-run",
            code_provenance=_provenance(source_registry_sha256=source.registry_sha256),
            dependency_lock_sha256="c" * 64,
            methodology_sha256="d" * 64,
        )


def test_source_hash_mismatch_and_unsafe_member_fail_before_output(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"../escape.json": json.dumps(_document("owner/repo", "npm"))})
    ledger, candidate_manifest, composite, final_output_manifest = _candidate_inputs(tmp_path, [])
    registry = _fixture_registry(tmp_path, archive)
    source = load_frozen_nominal_pool_source(registry)
    with pytest.raises(NominalPoolError, match="unsafe ZIP member"):
        materialize_nominal_pool(
            source=source,
            candidate_label_ledger=ledger,
            candidate_label_manifest=candidate_manifest,
            terminal_discovery_composite=composite,
            final_candidate_output_manifest=final_output_manifest,
            output_directory=tmp_path / "output",
            run_id="fixture-run",
            code_provenance=_provenance(source_registry_sha256=source.registry_sha256),
            dependency_lock_sha256="c" * 64,
            methodology_sha256="d" * 64,
        )
    assert not (tmp_path / "escape.json").exists()


def test_output_manifest_reconciles_rows_schema_and_source_closure(tmp_path: Path) -> None:
    archive = tmp_path / "dataset.zip"
    _write_zip(archive, {"a.json": json.dumps(_document("owner/repo", "npm"))})
    outputs = _run(tmp_path, archive, [])
    manifest = json.loads(outputs.manifest.read_text())
    assert manifest["invocation_commit"] == CODE_COMMIT
    assert manifest["executor_role"] == "private_research_workspace"
    expected_provenance = _provenance(source_registry_sha256=manifest["source_registry_sha256"])
    assert (
        manifest["source_closure_bundle_sha256"]
        == expected_provenance.executed_source_bundle_sha256
    )
    for path in (outputs.pairs, outputs.source_evidence, outputs.exclusions):
        assert manifest["output_row_counts"][path.name] == pq.read_metadata(path).num_rows
        assert manifest["outputs_sha256"][path.name] == sha256_file(path)
