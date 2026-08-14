from __future__ import annotations

from pathlib import Path

import pytest

from sbomtrail.revision.discovery import (
    DiscoveryConfigError,
    PaginationCompleteness,
    PaginationReceipt,
    PartitionAction,
    PartitionObservation,
    RecallMembership,
    ReusableWorkflowCoordinate,
    ReverseCallPlanState,
    ReverseCallStatus,
    SearchBoundarySnapshot,
    SizePartition,
    advance_reverse_call_plan,
    compare_search_boundaries,
    load_discovery_config,
    membership_diagnostics,
    partition_action,
    reverse_call_query,
    workflow_path_in_scope,
)

CONFIG = Path("configs/revision_v1/discovery_queries.yaml")


def test_config_load_is_immutable_and_byte_identified() -> None:
    config = load_discovery_config(CONFIG)
    assert config.schema_version == 1
    assert config.minimum_file_size == 0
    assert config.maximum_file_size == 393_215
    assert config.result_cap == 1_000
    assert len(config.sha256) == 64
    assert tuple(config.query_by_id) == tuple(query.query_id for query in config.queries)
    with pytest.raises(TypeError):
        config.query_by_id["new"] = config.queries[0]  # type: ignore[index]


def test_workflow_query_children_have_exact_scope_and_non_workflow_is_unrestricted() -> None:
    config = load_discovery_config(CONFIG)
    yml = config.query_by_id["wf_anchore_action__path_yml"]
    yaml = config.query_by_id["wf_anchore_action__path_yaml"]
    assert workflow_path_in_scope(yml, ".github/workflows/release.yml")
    assert workflow_path_in_scope(yaml, ".github/workflows/release.yaml")
    for rejected in (
        ".github/workflows/release.yaml",
        ".github/workflows/release.md",
        ".github/workflows/release.yml.DISABLED",
        ".github/workflows/nested/release.yml",
    ):
        assert not workflow_path_in_scope(yml, rejected)
    assert workflow_path_in_scope(config.query_by_id["make_microsoft"], "docs/example.md")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            "id: wf_microsoft_repo__path_yml",
            "id: ../escape",
            "safe discovery identifier",
        ),
        ("endpoint: /search/code", "endpoint: https://example.test/steal", "frozen"),
    ],
)
def test_config_rejects_unsafe_query_ids_and_non_github_endpoint(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    with pytest.raises(DiscoveryConfigError, match=message):
        load_discovery_config(path)


@pytest.mark.parametrize(
    ("minimum", "maximum"),
    [(0, 1), (0, 393_215), (7, 12), (91, 92)],
)
def test_inclusive_partition_bisection_has_no_gap_or_overlap(minimum: int, maximum: int) -> None:
    parent = SizePartition(minimum, maximum)
    left, right = parent.bisect()
    assert left.minimum == parent.minimum
    assert left.maximum + 1 == right.minimum
    assert right.maximum == parent.maximum
    assert left.width + right.width == parent.width


def test_partition_action_retrieves_bisects_retries_and_fails_closed() -> None:
    broad = SizePartition(0, 393_215)
    retrieve = partition_action(
        PartitionObservation(broad, 1_000, False), result_cap=1_000, maximum_retries=5
    )
    assert retrieve.action is PartitionAction.RETRIEVE_SINGLE_PAGE

    bisect = partition_action(
        PartitionObservation(broad, 1_001, False), result_cap=1_000, maximum_retries=5
    )
    assert bisect.action is PartitionAction.BISECT
    assert bisect.children == broad.bisect()

    retry = partition_action(
        PartitionObservation(broad, 1, True, retry_count=4),
        result_cap=1_000,
        maximum_retries=5,
    )
    assert retry.action is PartitionAction.RETRY

    exhausted = partition_action(
        PartitionObservation(broad, 1, True, retry_count=5),
        result_cap=1_000,
        maximum_retries=5,
    )
    assert exhausted.action is PartitionAction.DISCOVERY_INCOMPLETE

    collision = partition_action(
        PartitionObservation(SizePartition(42, 42), 1_001, False),
        result_cap=1_000,
        maximum_retries=5,
    )
    assert collision.action is PartitionAction.DISCOVERY_INCOMPLETE
    assert collision.reason == "one_byte_partition_exceeds_result_cap"


def test_schema_v4_leaf_boundary_is_exactly_100() -> None:
    broad = SizePartition(0, 393_215)
    assert (
        partition_action(
            PartitionObservation(broad, 100, False),
            result_cap=100,
            maximum_retries=5,
        ).action
        is PartitionAction.RETRIEVE_SINGLE_PAGE
    )
    assert (
        partition_action(
            PartitionObservation(broad, 101, False),
            result_cap=100,
            maximum_retries=5,
        ).action
        is PartitionAction.BISECT
    )


def test_pagination_receipt_requires_every_page_and_exact_item_count() -> None:
    complete = PaginationReceipt(201, 100, 1_000, (1, 2, 3), 201)
    assert complete.expected_pages == (1, 2, 3)
    assert complete.missing_pages == ()
    assert complete.state is PaginationCompleteness.COMPLETE

    missing = PaginationReceipt(201, 100, 1_000, (1, 3), 101)
    assert missing.missing_pages == (2,)
    assert missing.state is PaginationCompleteness.MISSING_PAGES
    mismatch = PaginationReceipt(201, 100, 1_000, (1, 2, 3), 200)
    assert mismatch.state is PaginationCompleteness.ITEM_COUNT_MISMATCH
    over_cap = PaginationReceipt(1_001, 100, 1_000, tuple(range(1, 11)), 1_000)
    assert over_cap.state is PaginationCompleteness.OVER_CAP
    incomplete = PaginationReceipt(2, 100, 1_000, (1,), 2, incomplete_results=True)
    assert incomplete.state is PaginationCompleteness.RESPONSE_INCOMPLETE
    assert PaginationReceipt(0, 100, 1_000, (1,), 0).expected_pages == (1,)


def _membership(
    query_id: str,
    channel: str,
    repository: str,
    *,
    path: str = ".github/workflows/sbom.yml",
    sha: str = "a" * 40,
) -> RecallMembership:
    return RecallMembership(query_id, channel, "size-0-9", repository, path, sha)


def test_memberships_preserve_query_provenance_and_deterministic_yields() -> None:
    rows = [
        _membership("q2", "shell", "R2"),
        _membership("q1", "workflow", "R1"),
        _membership("q2", "shell", "R1"),
        _membership("q1", "workflow", "R1"),  # exact replay duplicate
        _membership("q3", "workflow", "R3"),
    ]
    diagnostics = membership_diagnostics(
        list(reversed(rows)),
        query_order=("q1", "q2", "q3"),
        channel_order=("workflow", "shell"),
    )
    assert len(diagnostics.memberships) == 4
    assert diagnostics.unique_blob_count == 3
    assert diagnostics.unique_repository_count == 3
    assert [point.marginal_unique_repositories for point in diagnostics.query_yield] == [
        1,
        1,
        1,
    ]
    assert [point.cumulative_unique_repositories for point in diagnostics.query_yield] == [
        1,
        2,
        3,
    ]
    q1_q2 = next(
        cell for cell in diagnostics.query_overlap if cell.left == "q1" and cell.right == "q2"
    )
    assert q1_q2.shared_unique_repositories == 1
    workflow_shell = next(
        cell
        for cell in diagnostics.channel_overlap
        if cell.left == "workflow" and cell.right == "shell"
    )
    assert workflow_shell.shared_unique_repositories == 1


def _boundary(partition_id: str, total: int, suffix: str) -> SearchBoundarySnapshot:
    return SearchBoundarySnapshot(partition_id, total, (("R1", "path", suffix * 40),))


def test_live_boundary_comparison_detects_content_and_partition_drift() -> None:
    before = [_boundary("q:size-0-9", 1, "a"), _boundary("q:size-10-19", 1, "b")]
    stable = compare_search_boundaries(before, list(reversed(before)))
    assert stable.stable
    assert stable.classification == "STABLE"

    after = [_boundary("q:size-0-9", 1, "c"), _boundary("q:size-20-29", 1, "d")]
    drift = compare_search_boundaries(before, after)
    assert drift.classification == "SOURCE_DRIFT_INCOMPLETE"
    assert drift.changed_partitions == ("q:size-0-9",)
    assert drift.missing_from_post == ("q:size-10-19",)
    assert drift.added_in_post == ("q:size-20-29",)


def test_reverse_call_plan_reaches_fixed_point_and_fails_on_unresolved_reference() -> None:
    root = ReusableWorkflowCoordinate("org", "shared", ".github/workflows/sbom.yml")
    caller = ReusableWorkflowCoordinate("org", "caller", ".github/workflows/build.yml")
    state = ReverseCallPlanState.seed([root])
    assert state.frontier == (root,)
    assert reverse_call_query(root, "yml") == (
        '"uses:org/shared/.github/workflows/sbom.yml@" '
        "path:/.github/workflows/*.yml"
    )
    assert reverse_call_query(root, "yaml") == (
        '"uses:org/shared/.github/workflows/sbom.yml@" '
        "path:/.github/workflows/*.yaml"
    )

    next_state = advance_reverse_call_plan(state, verified_qualifying_coordinates=[root, caller])
    assert next_state.status is ReverseCallStatus.CONTINUE
    assert next_state.frontier == (caller,)
    fixed = advance_reverse_call_plan(next_state, verified_qualifying_coordinates=[root, caller])
    assert fixed.status is ReverseCallStatus.FIXED_POINT
    assert fixed.frontier == ()

    incomplete = advance_reverse_call_plan(
        state,
        verified_qualifying_coordinates=[root],
        unresolved_references=["dynamic expression at caller.yml:12"],
    )
    assert incomplete.status is ReverseCallStatus.DISCOVERY_INCOMPLETE
    assert incomplete.unresolved_references == ("dynamic expression at caller.yml:12",)
