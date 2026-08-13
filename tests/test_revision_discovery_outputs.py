from __future__ import annotations

import json
from pathlib import Path

import polars as pl
import pytest

from sbomtrail.revision.discovery import (
    RecallMembership,
    SearchBoundarySnapshot,
    compare_search_boundaries,
    load_discovery_config,
    membership_diagnostics,
)
from sbomtrail.revision.discovery_outputs import (
    IncompleteDiscoveryError,
    load_complete_checkpoints,
    write_discovery_outputs,
)
from sbomtrail.revision.github_discovery import DiscoveryCheckpointStore, QueryRetrieval


def _query(query_id: str, channel: str) -> QueryRetrieval:
    membership = RecallMembership(
        query_id,
        channel,
        f"{query_id}:size-0-1",
        "NODE",
        "p",
        "b",
        "owner/repository",
        123,
    )
    boundary = SearchBoundarySnapshot(f"{query_id}:size-0-1", 1, (membership.blob_key,))
    return QueryRetrieval(
        query_id,
        (membership,),
        (boundary,),
        (boundary,),
        compare_search_boundaries((boundary,), (boundary,)),
        (),
    )


def test_partial_checkpoint_set_is_rejected(tmp_path: Path) -> None:
    config = load_discovery_config(Path("configs/revision_v1/discovery_queries.yaml"))
    store = DiscoveryCheckpointStore(tmp_path, config.sha256)
    store.save(_query(config.queries[0].query_id, config.queries[0].channel))
    with pytest.raises(IncompleteDiscoveryError, match="missing discovery checkpoints"):
        load_complete_checkpoints(config, store)


def test_outputs_are_stable_sorted_and_manifested(tmp_path: Path) -> None:
    config = load_discovery_config(Path("configs/revision_v1/discovery_queries.yaml"))
    queries = tuple(_query(row.query_id, row.channel) for row in config.queries)
    memberships = [item for query in reversed(queries) for item in query.memberships]
    diagnostics = membership_diagnostics(
        memberships,
        query_order=tuple(row.query_id for row in config.queries),
        channel_order=tuple(dict.fromkeys(row.channel for row in config.queries)),
    )
    hashes = write_discovery_outputs(
        destination=tmp_path,
        config=config,
        queries=queries,
        diagnostics=diagnostics,
        code_commit="a" * 40,
    )
    assert set(hashes) == {
        "recall_membership.parquet",
        "query_completeness.parquet",
        "discovery_yield.parquet",
        "discovery_overlap.parquet",
        "manifest.json",
    }
    frame = pl.read_parquet(tmp_path / "recall_membership.parquet")
    assert frame["query_id"].to_list() == sorted(frame["query_id"].to_list())
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert manifest["status"] == "COMPLETE"
    assert manifest["query_count"] == len(config.queries)
    assert "retrieved_at" not in manifest
