from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import polars as pl
import pyarrow.parquet as pq
import pytest

from sbomtrail.revision.discovery import (
    DiscoveryConfig,
    RecallMembership,
    compare_search_boundaries,
    load_discovery_config,
)
from sbomtrail.revision.discovery_outputs import (
    CANDIDATE_IDENTITY_SCHEMA,
    IncompleteDiscoveryError,
    _candidate_identity_frame,
    write_discovery_outputs,
    write_static_discovery_intermediate,
)
from sbomtrail.revision.github_discovery import (
    DISCOVERY_SOURCE_PATHS,
    DiscoveryCheckpointStore,
    DiscoveryRunIdentity,
    GitHubCodeSearchClient,
    GitHubDiscoveryOrchestrator,
    ImmutableResponseCache,
    QueryRetrieval,
)

CONFIG = Path("configs/revision_v1/discovery_queries.yaml")


class _Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 8, 13, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.value += timedelta(microseconds=1)
        return self.value


def _run(tmp_path: Path) -> tuple[DiscoveryConfig, Path, str]:
    base = load_discovery_config(CONFIG)
    queries = base.queries[:2]
    config = replace(
        base,
        queries=queries,
        query_by_id={query.query_id: query for query in queries},
    )
    cache_root = tmp_path / "cache"
    run_id = "output-run"
    run_root = cache_root / "runs" / run_id
    rows = tuple(
        (
            path,
            config.sha256
            if path == "configs/revision_v1/discovery_queries.yaml"
            else hashlib.sha256(path.encode()).hexdigest(),
        )
        for path in DISCOVERY_SOURCE_PATHS
    )
    encoded = (
        json.dumps(
            [{"path": path, "sha256": digest} for path, digest in rows],
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    identity = DiscoveryRunIdentity(
        run_id,
        config.sha256,
        tuple(query.query_id for query in config.queries),
        rows,
        hashlib.sha256(encoded).hexdigest(),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        extension = "yaml" if "*.yaml" in request.url.params["q"] else "yml"
        return httpx.Response(
            200,
            json={
                "total_count": 1,
                "incomplete_results": False,
                "items": [
                    {
                        "repository": {
                            "node_id": "R1",
                            "full_name": "owner/repo",
                            "id": 1,
                        },
                        "path": f".github/workflows/sbom.{extension}",
                        "sha": "c" * 40,
                    }
                ],
            },
        )

    store = DiscoveryCheckpointStore(run_root / "checkpoints", config.sha256, identity)
    store.record_invocation(
        code_commit="a" * 40,
        dependency_lock_sha256="b" * 64,
        api_version=config.github_api_version,
    )
    with GitHubCodeSearchClient(
        token="test-token",
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
        assert result.complete, result.failures
    return config, cache_root, run_id


def test_static_intermediate_revalidates_receipts_without_final_claim(
    tmp_path: Path,
) -> None:
    config, cache_root, run_id = _run(tmp_path)
    destination = tmp_path / "output"
    hashes = write_static_discovery_intermediate(
        destination=destination,
        config=config,
        cache_root=cache_root,
        run_id=run_id,
    )
    assert set(hashes) == {
        "manifest.json",
        "static_query_completeness.parquet",
        "static_recall_membership.parquet",
    }
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["run_id"] == run_id
    assert manifest["run_manifest_sha256"]
    assert manifest["status"] == "STATIC_SEARCH_COMPLETE"
    assert manifest["final_candidate_outputs_authorized"] is False
    rows = pl.read_parquet(destination / "static_query_completeness.parquet")
    assert rows.height == 2


def test_output_gate_fails_before_materialization_on_tampered_receipt(
    tmp_path: Path,
) -> None:
    config, cache_root, run_id = _run(tmp_path)
    body = next((cache_root / "runs" / run_id / "receipts").glob("*/body"))
    body.write_bytes(b"{}")
    destination = tmp_path / "output"
    with pytest.raises(IncompleteDiscoveryError, match="RECEIPT_BODY_HASH_MISMATCH"):
        write_static_discovery_intermediate(
            destination=destination,
            config=config,
            cache_root=cache_root,
            run_id=run_id,
        )
    assert not destination.exists()


def test_static_only_final_output_is_forbidden(tmp_path: Path) -> None:
    config, cache_root, run_id = _run(tmp_path)
    destination = tmp_path / "final-output"
    with pytest.raises(IncompleteDiscoveryError, match="STATIC_ONLY_OUTPUT_FORBIDDEN"):
        write_discovery_outputs(
            destination=destination,
            config=config,
            cache_root=cache_root,
            run_id=run_id,
        )
    assert not destination.exists()


def test_output_gate_refuses_partial_frozen_85_query_run(tmp_path: Path) -> None:
    config = load_discovery_config(CONFIG)
    assert len(config.queries) == 85
    destination = tmp_path / "output"
    (tmp_path / "cache" / "runs" / "partial-run").mkdir(parents=True)
    with pytest.raises(IncompleteDiscoveryError, match="CACHE_EVIDENCE_MISSING"):
        write_discovery_outputs(
            destination=destination,
            config=config,
            cache_root=tmp_path / "cache",
            run_id="partial-run",
        )
    assert not destination.exists()


def test_candidate_identity_ledger_has_exact_schema_content_id_and_alias_contract(
    tmp_path: Path,
) -> None:
    membership = RecallMembership(
        "query",
        "channel",
        "query:unpartitioned",
        "NODE",
        ".github/workflows/sbom.yml",
        "a" * 40,
        "OldOwner/OldRepo",
        1,
    )
    query = QueryRetrieval(
        "query",
        (membership,),
        (),
        (),
        compare_search_boundaries((), ()),
        (),
    )
    table = _candidate_identity_frame(
        queries=(query,),
        repositories=(
            {
                "canonical_repository": "newowner/newrepo",
                "github_node_id": "NODE",
                "pinned_tip": "b" * 40,
                "snapshot_sha256": "c" * 64,
            },
        ),
    )
    path = tmp_path / "candidate_identities.parquet"
    pq.write_table(table, path)
    assert pq.read_schema(path).equals(CANDIDATE_IDENTITY_SCHEMA, check_metadata=False)
    row = pq.read_table(path).to_pylist()[0]
    assert json.loads(row["known_aliases_json"]) == []
    payload = {
        "github_node_id": row["github_node_id"],
        "requested_identity": row["requested_identity"],
        "normalized_requested_identity": row["normalized_requested_identity"],
        "known_aliases": [],
        "canonical_repository": row["canonical_repository"],
        "candidate_source_provenance_json": row["candidate_source_provenance_json"],
    }
    expected = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert row["candidate_record_id"] == expected


def test_candidate_identity_provenance_distinguishes_ready_static_and_dynamic() -> None:
    static_membership = RecallMembership(
        "static-query",
        "workflow_search",
        "static-query:unpartitioned",
        "MIXED_NODE",
        ".github/workflows/static.yml",
        "a" * 40,
        "Org/Mixed",
        1,
    )
    dynamic_membership = RecallMembership(
        "dynamic-query",
        "reverse_external_coordinate",
        "dynamic-query:unpartitioned",
        "MIXED_NODE",
        ".github/workflows/caller.yml",
        "b" * 40,
        "org/mixed",
        1,
    )
    queries = tuple(
        QueryRetrieval(
            query_id,
            (membership,),
            (),
            (),
            compare_search_boundaries((), ()),
            (),
        )
        for query_id, membership in (
            ("static-query", static_membership),
            ("dynamic-query", dynamic_membership),
        )
    )
    table = _candidate_identity_frame(
        queries=queries,
        repositories=(
            {
                "canonical_repository": "org/mixed",
                "github_node_id": "MIXED_NODE",
            },
        ),
        ready_repositories=(
            {
                "requested_identity": "Org/Mixed",
                "canonical_repository": "org/mixed",
                "github_node_id": "MIXED_NODE",
                "pinned_tip": "c" * 40,
            },
        ),
        dynamic_query_iterations={"dynamic-query": 2},
    )
    provenance = json.loads(table.to_pylist()[0]["candidate_source_provenance_json"])
    assert provenance["ready_source_membership"] == {
        "requested_identity": "Org/Mixed",
        "normalized_requested_identity": "org/mixed",
        "canonical_repository": "org/mixed",
        "pinned_tip": "c" * 40,
    }
    assert [row["retrieval_stage"] for row in provenance["recall_memberships"]] == [
        "dynamic",
        "static",
    ]
    assert [row["iteration"] for row in provenance["recall_memberships"]] == [2, None]
