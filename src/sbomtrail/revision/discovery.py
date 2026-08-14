"""Deterministic planning primitives for revised candidate discovery.

This module intentionally performs no network or GitHub operations.  It turns
the frozen discovery configuration and future response metadata into explicit
partition, pagination, membership, drift, and reverse-call planning states.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml


class DiscoveryConfigError(ValueError):
    """Raised when the frozen discovery manifest violates its contract."""


SAFE_DISCOVERY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


@dataclass(frozen=True, order=True)
class QueryDefinition:
    """One pre-frozen query and its discovery channel."""

    query_id: str
    channel: str
    query: str
    base_query_id: str | None = None
    extension_family: str | None = None

    @property
    def workflow_path_family(self) -> bool:
        return self.base_query_id is not None


@dataclass(frozen=True)
class DiscoveryConfig:
    """Immutable, validated view of ``discovery_queries.yaml``."""

    schema_version: int
    manifest_version: str
    endpoint: str
    github_api_version: str
    per_page: int
    result_cap: int
    minimum_file_size: int
    maximum_file_size: int
    maximum_retries: int
    retry_schedule_seconds: tuple[int, ...]
    queries: tuple[QueryDefinition, ...]
    sha256: str
    query_by_id: Mapping[str, QueryDefinition]


def _mapping(value: object, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DiscoveryConfigError(f"{location} must be a mapping")
    return value


def _integer(value: object, location: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise DiscoveryConfigError(f"{location} must be an integer >= {minimum}")
    return value


def _text(value: object, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DiscoveryConfigError(f"{location} must be a non-empty string")
    return value


def _integer_tuple(value: object, location: str) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise DiscoveryConfigError(f"{location} must be a list")
    return tuple(_integer(item, f"{location}[{index}]") for index, item in enumerate(value))


def load_discovery_config(path: Path) -> DiscoveryConfig:
    """Load and freeze the prospective candidate-discovery contract.

    The byte hash is retained because YAML key order and comments are part of
    the frozen scientific artifact even when they do not alter parsed values.
    """

    payload_bytes = path.read_bytes()
    root = _mapping(yaml.safe_load(payload_bytes), str(path))
    schema_version = _integer(root.get("schema_version"), "schema_version", minimum=1)
    if schema_version != 1:
        raise DiscoveryConfigError(f"unsupported schema_version: {schema_version}")
    if root.get("global_unique_repository_limit") != "none":
        raise DiscoveryConfigError("global_unique_repository_limit must remain 'none'")

    algorithm = _mapping(root.get("partition_algorithm"), "partition_algorithm")
    initial_range = _integer_tuple(
        algorithm.get("initial_file_size_range_bytes"),
        "partition_algorithm.initial_file_size_range_bytes",
    )
    if len(initial_range) != 2 or initial_range[0] > initial_range[1]:
        raise DiscoveryConfigError("initial file-size range must be two inclusive bounds")
    maximum_retries = _integer(
        algorithm.get("maximum_retries"), "partition_algorithm.maximum_retries"
    )
    retry_schedule = _integer_tuple(
        algorithm.get("retry_schedule_seconds"),
        "partition_algorithm.retry_schedule_seconds",
    )
    if len(retry_schedule) != maximum_retries:
        raise DiscoveryConfigError("retry schedule length must equal maximum_retries")
    reverse = _mapping(root.get("iterative_reverse_call_search"), "iterative_reverse_call_search")
    expected_reverse = {
        "enabled": True,
        "coordinate_rule": "literal_uses_owner_repository_path_at_prefix",
        "termination": "no_new_verified_qualifying_coordinates",
        "partition_algorithm": "same_as_leaf_queries",
        "unresolved_iteration_rule": "discovery_incomplete",
        "dynamic_cache_root_template": "dynamic-cache/{iteration:04d}",
        "cache_root_binding": "explicit_evidence_root_relative_manifest_field",
        "caller_acquisition": "canonicalize_pin_and_verify_exact_git_snapshot",
    }
    if reverse != expected_reverse:
        raise DiscoveryConfigError("iterative reverse-call contract differs from the freeze")

    raw_queries = root.get("queries")
    if not isinstance(raw_queries, list) or not raw_queries:
        raise DiscoveryConfigError("queries must be a non-empty list")
    queries: list[QueryDefinition] = []
    for index, value in enumerate(raw_queries):
        row = _mapping(value, f"queries[{index}]")
        base_query_id = row.get("base_query_id")
        extension_family = row.get("extension_family")
        if (base_query_id is None) != (extension_family is None):
            raise DiscoveryConfigError(
                f"queries[{index}] workflow-family metadata must be complete"
            )
        if base_query_id is not None:
            base_query_id = _text(base_query_id, f"queries[{index}].base_query_id")
            extension_family = _text(
                extension_family, f"queries[{index}].extension_family"
            )
        queries.append(
            QueryDefinition(
                query_id=_text(row.get("id"), f"queries[{index}].id"),
                channel=_text(row.get("channel"), f"queries[{index}].channel"),
                query=_text(row.get("query"), f"queries[{index}].query"),
                base_query_id=base_query_id,
                extension_family=extension_family,
            )
        )
        if not SAFE_DISCOVERY_ID.fullmatch(queries[-1].query_id):
            raise DiscoveryConfigError(
                f"queries[{index}].id violates the safe discovery identifier contract"
            )
    query_ids = [query.query_id for query in queries]
    if len(query_ids) != len(set(query_ids)):
        raise DiscoveryConfigError("query IDs must be unique")
    workflow_families: dict[str, list[QueryDefinition]] = defaultdict(list)
    for query in queries:
        if query.workflow_path_family:
            assert query.base_query_id is not None
            assert query.extension_family is not None
            workflow_families[query.base_query_id].append(query)
            expected_id = f"{query.base_query_id}__path_{query.extension_family}"
            expected_suffix = f" path:/.github/workflows/*.{query.extension_family}"
            if (
                query.extension_family not in {"yml", "yaml"}
                or query.query_id != expected_id
                or not query.query.endswith(expected_suffix)
                or query.channel not in {"workflow_direct_action", "workflow_direct_cli"}
            ):
                raise DiscoveryConfigError(
                    f"query {query.query_id} violates the anchored workflow-family contract"
                )
        elif query.channel.startswith("workflow_"):
            raise DiscoveryConfigError(
                f"query {query.query_id} lacks anchored workflow-family metadata"
            )
    for base_query_id, family in workflow_families.items():
        if [query.extension_family for query in family] != ["yml", "yaml"]:
            raise DiscoveryConfigError(
                f"workflow base query {base_query_id} must have ordered yml/yaml children"
            )

    query_by_id = MappingProxyType({query.query_id: query for query in queries})
    endpoint = _text(root.get("endpoint"), "endpoint")
    if endpoint != "/search/code":
        raise DiscoveryConfigError("endpoint must remain the frozen GitHub code-search path")
    per_page = _integer(root.get("per_page"), "per_page", minimum=1)
    if (
        _integer(
            root.get("scientific_terminal_leaf_maximum"),
            "scientific_terminal_leaf_maximum",
            minimum=1,
        )
        != per_page
    ):
        raise DiscoveryConfigError("scientific terminal leaf maximum must equal per_page")
    if root.get("receipt_schema_version") != 4 or root.get("request_roles") != [
        "START_PROBE",
        "START_LEAF",
        "END_LEAF",
    ]:
        raise DiscoveryConfigError("schema-v4 request-role contract is not frozen")
    return DiscoveryConfig(
        schema_version=schema_version,
        manifest_version=_text(root.get("manifest_version"), "manifest_version"),
        endpoint=endpoint,
        github_api_version=_text(root.get("github_api_version"), "github_api_version"),
        per_page=per_page,
        result_cap=_integer(
            root.get("maximum_addressable_results_per_query"),
            "maximum_addressable_results_per_query",
            minimum=1,
        ),
        minimum_file_size=initial_range[0],
        maximum_file_size=initial_range[1],
        maximum_retries=maximum_retries,
        retry_schedule_seconds=retry_schedule,
        queries=tuple(queries),
        sha256=hashlib.sha256(payload_bytes).hexdigest(),
        query_by_id=query_by_id,
    )


def workflow_path_in_scope(query: QueryDefinition, path: str) -> bool:
    """Return whether a GitHub result belongs to its declared workflow family."""

    if not query.workflow_path_family:
        return True
    assert query.extension_family is not None
    return re.fullmatch(
        rf"\.github/workflows/[^/]+\.{re.escape(query.extension_family)}", path
    ) is not None


@dataclass(frozen=True, order=True)
class SizePartition:
    """An inclusive GitHub file-size partition."""

    minimum: int
    maximum: int

    def __post_init__(self) -> None:
        if self.minimum < 0 or self.maximum < self.minimum:
            raise ValueError("size partition requires 0 <= minimum <= maximum")

    @property
    def width(self) -> int:
        """Return the number of integer byte sizes in this inclusive range."""

        return self.maximum - self.minimum + 1

    @property
    def qualifier(self) -> str:
        return f"size:{self.minimum}..{self.maximum}"

    def bisect(self) -> tuple[SizePartition, SizePartition]:
        """Split without gaps or overlap at the integer midpoint."""

        if self.width == 1:
            raise ValueError("a one-byte partition cannot be bisected")
        midpoint = (self.minimum + self.maximum) // 2
        return (
            SizePartition(self.minimum, midpoint),
            SizePartition(midpoint + 1, self.maximum),
        )


@dataclass(frozen=True)
class PartitionObservation:
    """Response metadata required to choose a partition action."""

    partition: SizePartition
    total_count: int
    incomplete_results: bool
    retry_count: int = 0

    def __post_init__(self) -> None:
        if self.total_count < 0 or self.retry_count < 0:
            raise ValueError("counts cannot be negative")


class PartitionAction(StrEnum):
    RETRY = "RETRY"
    RETRIEVE_SINGLE_PAGE = "RETRIEVE_SINGLE_PAGE"
    BISECT = "BISECT"
    DISCOVERY_INCOMPLETE = "DISCOVERY_INCOMPLETE"


@dataclass(frozen=True)
class PartitionDecision:
    action: PartitionAction
    children: tuple[SizePartition, ...] = ()
    reason: str | None = None


def partition_action(
    observation: PartitionObservation,
    *,
    result_cap: int,
    maximum_retries: int,
) -> PartitionDecision:
    """Apply inclusive bisection at the scientific one-response leaf cap.

    ``result_cap`` is retained as the public argument name for compatibility,
    but schema-v4 callers pass ``per_page`` (100), not GitHub's 1,000-result
    addressability diagnostic.
    """

    if result_cap < 1 or maximum_retries < 0:
        raise ValueError("invalid cap or retry maximum")
    if observation.incomplete_results:
        if observation.retry_count < maximum_retries:
            return PartitionDecision(PartitionAction.RETRY, reason="incomplete_results")
        return PartitionDecision(
            PartitionAction.DISCOVERY_INCOMPLETE,
            reason="incomplete_results_after_retry_schedule",
        )
    if observation.total_count <= result_cap:
        return PartitionDecision(PartitionAction.RETRIEVE_SINGLE_PAGE)
    if observation.partition.width == 1:
        return PartitionDecision(
            PartitionAction.DISCOVERY_INCOMPLETE,
            reason="one_byte_partition_exceeds_result_cap",
        )
    return PartitionDecision(PartitionAction.BISECT, observation.partition.bisect())


class PaginationCompleteness(StrEnum):
    COMPLETE = "COMPLETE"
    MISSING_PAGES = "MISSING_PAGES"
    ITEM_COUNT_MISMATCH = "ITEM_COUNT_MISMATCH"
    RESPONSE_INCOMPLETE = "RESPONSE_INCOMPLETE"
    OVER_CAP = "OVER_CAP"


@dataclass(frozen=True)
class PaginationReceipt:
    """Machine-checkable pagination plan and observed receipt."""

    total_count: int
    per_page: int
    result_cap: int
    received_pages: tuple[int, ...]
    received_item_count: int
    incomplete_results: bool = False

    def __post_init__(self) -> None:
        if self.total_count < 0 or self.received_item_count < 0:
            raise ValueError("counts cannot be negative")
        if self.per_page < 1 or self.result_cap < 1:
            raise ValueError("per_page and result_cap must be positive")
        if any(page < 1 for page in self.received_pages):
            raise ValueError("page numbers are one-based")
        if len(self.received_pages) != len(set(self.received_pages)):
            raise ValueError("received pages must be unique")

    @property
    def expected_pages(self) -> tuple[int, ...]:
        page_count = max(1, math.ceil(self.total_count / self.per_page))
        return tuple(range(1, page_count + 1))

    @property
    def missing_pages(self) -> tuple[int, ...]:
        received = set(self.received_pages)
        return tuple(page for page in self.expected_pages if page not in received)

    @property
    def state(self) -> PaginationCompleteness:
        if self.incomplete_results:
            return PaginationCompleteness.RESPONSE_INCOMPLETE
        if self.total_count > self.result_cap:
            return PaginationCompleteness.OVER_CAP
        if self.missing_pages or tuple(sorted(self.received_pages)) != self.expected_pages:
            return PaginationCompleteness.MISSING_PAGES
        if self.received_item_count != self.total_count:
            return PaginationCompleteness.ITEM_COUNT_MISMATCH
        return PaginationCompleteness.COMPLETE


@dataclass(frozen=True, order=True)
class RecallMembership:
    """One preserved query/partition membership before repository deduplication."""

    query_id: str
    channel: str
    partition_id: str
    repository_node_id: str
    path: str
    blob_sha: str
    repository_full_name: str | None = None
    repository_database_id: int | None = None

    @property
    def blob_key(self) -> tuple[str, str, str]:
        return (self.repository_node_id, self.path, self.blob_sha)

    @property
    def membership_key(self) -> tuple[str, str, str, str, str]:
        return (self.query_id, self.partition_id, *self.blob_key)


@dataclass(frozen=True)
class YieldPoint:
    label: str
    observed_repositories: int
    marginal_unique_repositories: int
    cumulative_unique_repositories: int


@dataclass(frozen=True)
class OverlapCell:
    left: str
    right: str
    shared_unique_repositories: int


@dataclass(frozen=True)
class MembershipDiagnostics:
    memberships: tuple[RecallMembership, ...]
    unique_blob_count: int
    unique_repository_count: int
    query_yield: tuple[YieldPoint, ...]
    channel_yield: tuple[YieldPoint, ...]
    query_overlap: tuple[OverlapCell, ...]
    channel_overlap: tuple[OverlapCell, ...]


def _yield_points(
    repositories: Mapping[str, frozenset[str]], order: Sequence[str]
) -> tuple[YieldPoint, ...]:
    seen: set[str] = set()
    points: list[YieldPoint] = []
    for label in order:
        observed = repositories.get(label, frozenset())
        marginal = observed - seen
        seen.update(observed)
        points.append(YieldPoint(label, len(observed), len(marginal), len(seen)))
    return tuple(points)


def _overlap_cells(
    repositories: Mapping[str, frozenset[str]], labels: Sequence[str]
) -> tuple[OverlapCell, ...]:
    return tuple(
        OverlapCell(left, right, len(repositories[left] & repositories[right]))
        for left in labels
        for right in labels
    )


def membership_diagnostics(
    rows: Sequence[RecallMembership],
    *,
    query_order: Sequence[str],
    channel_order: Sequence[str] | None = None,
) -> MembershipDiagnostics:
    """Preserve memberships and compute deterministic yield/overlap diagnostics."""

    unique_by_key = {row.membership_key: row for row in rows}
    memberships = tuple(sorted(unique_by_key.values()))
    configured_queries = tuple(query_order)
    if len(configured_queries) != len(set(configured_queries)):
        raise ValueError("query_order must not contain duplicates")
    observed_query_ids = {row.query_id for row in memberships}
    unknown_queries = observed_query_ids - set(configured_queries)
    if unknown_queries:
        raise ValueError(f"memberships contain unknown query IDs: {sorted(unknown_queries)}")

    query_repositories_mutable: defaultdict[str, set[str]] = defaultdict(set)
    channel_repositories_mutable: defaultdict[str, set[str]] = defaultdict(set)
    for row in memberships:
        query_repositories_mutable[row.query_id].add(row.repository_node_id)
        channel_repositories_mutable[row.channel].add(row.repository_node_id)
    query_repositories = {
        query_id: frozenset(query_repositories_mutable[query_id]) for query_id in configured_queries
    }
    if channel_order is None:
        channels = tuple(sorted(channel_repositories_mutable))
    else:
        channels = tuple(channel_order)
        if len(channels) != len(set(channels)):
            raise ValueError("channel_order must not contain duplicates")
        unknown_channels = set(channel_repositories_mutable) - set(channels)
        if unknown_channels:
            raise ValueError(f"memberships contain unknown channels: {sorted(unknown_channels)}")
    channel_repositories = {
        channel: frozenset(channel_repositories_mutable[channel]) for channel in channels
    }
    return MembershipDiagnostics(
        memberships=memberships,
        unique_blob_count=len({row.blob_key for row in memberships}),
        unique_repository_count=len({row.repository_node_id for row in memberships}),
        query_yield=_yield_points(query_repositories, configured_queries),
        channel_yield=_yield_points(channel_repositories, channels),
        query_overlap=_overlap_cells(query_repositories, configured_queries),
        channel_overlap=_overlap_cells(channel_repositories, channels),
    )


@dataclass(frozen=True, order=True)
class SearchBoundarySnapshot:
    """Pre- or post-run observation of one search partition boundary."""

    partition_id: str
    total_count: int
    blob_keys: tuple[tuple[str, str, str], ...]

    def __post_init__(self) -> None:
        if self.total_count < 0:
            raise ValueError("total_count cannot be negative")
        if tuple(sorted(set(self.blob_keys))) != self.blob_keys:
            raise ValueError("blob_keys must be sorted and unique")


@dataclass(frozen=True)
class DriftComparison:
    stable: bool
    changed_partitions: tuple[str, ...]
    missing_from_post: tuple[str, ...]
    added_in_post: tuple[str, ...]

    @property
    def classification(self) -> str:
        return "STABLE" if self.stable else "SOURCE_DRIFT_INCOMPLETE"


def compare_search_boundaries(
    before: Sequence[SearchBoundarySnapshot], after: Sequence[SearchBoundarySnapshot]
) -> DriftComparison:
    """Compare the frozen pre/post boundary diagnostics without hiding drift."""

    before_by_id = _unique_snapshots(before, "before")
    after_by_id = _unique_snapshots(after, "after")
    before_ids = set(before_by_id)
    after_ids = set(after_by_id)
    shared = before_ids & after_ids
    changed = tuple(
        sorted(
            partition_id
            for partition_id in shared
            if before_by_id[partition_id] != after_by_id[partition_id]
        )
    )
    missing = tuple(sorted(before_ids - after_ids))
    added = tuple(sorted(after_ids - before_ids))
    return DriftComparison(not (changed or missing or added), changed, missing, added)


def _unique_snapshots(
    snapshots: Sequence[SearchBoundarySnapshot], label: str
) -> dict[str, SearchBoundarySnapshot]:
    by_id = {snapshot.partition_id: snapshot for snapshot in snapshots}
    if len(by_id) != len(snapshots):
        raise ValueError(f"{label} boundary contains duplicate partition IDs")
    return by_id


@dataclass(frozen=True, order=True)
class ReusableWorkflowCoordinate:
    owner: str
    repository: str
    path: str

    def __post_init__(self) -> None:
        if not self.owner or not self.repository or not self.path:
            raise ValueError("reusable workflow coordinate components cannot be empty")
        if self.path.startswith("/") or "@" in self.path:
            raise ValueError("path must be repository-relative and exclude the ref separator")

    @property
    def literal_prefix(self) -> str:
        return f"uses:{self.owner}/{self.repository}/{self.path}@"


class ReverseCallStatus(StrEnum):
    CONTINUE = "CONTINUE"
    FIXED_POINT = "FIXED_POINT"
    DISCOVERY_INCOMPLETE = "DISCOVERY_INCOMPLETE"


@dataclass(frozen=True)
class ReverseCallPlanState:
    """State of the prospective reverse reusable-workflow search."""

    iteration: int
    known_coordinates: tuple[ReusableWorkflowCoordinate, ...]
    frontier: tuple[ReusableWorkflowCoordinate, ...]
    status: ReverseCallStatus
    unresolved_references: tuple[str, ...] = ()

    @classmethod
    def seed(cls, coordinates: Sequence[ReusableWorkflowCoordinate]) -> ReverseCallPlanState:
        unique = tuple(sorted(set(coordinates)))
        return cls(0, unique, unique, ReverseCallStatus.CONTINUE)


def advance_reverse_call_plan(
    state: ReverseCallPlanState,
    *,
    verified_qualifying_coordinates: Sequence[ReusableWorkflowCoordinate],
    unresolved_references: Sequence[str] = (),
) -> ReverseCallPlanState:
    """Advance until no new verified coordinate remains or uncertainty occurs."""

    if state.status is not ReverseCallStatus.CONTINUE:
        raise ValueError("only a CONTINUE state can advance")
    unresolved = tuple(sorted(set(unresolved_references)))
    known = set(state.known_coordinates)
    verified = set(verified_qualifying_coordinates)
    new_coordinates = tuple(sorted(verified - known))
    all_known = tuple(sorted(known | verified))
    if unresolved:
        return ReverseCallPlanState(
            state.iteration + 1,
            all_known,
            new_coordinates,
            ReverseCallStatus.DISCOVERY_INCOMPLETE,
            unresolved,
        )
    if new_coordinates:
        return ReverseCallPlanState(
            state.iteration + 1,
            all_known,
            new_coordinates,
            ReverseCallStatus.CONTINUE,
        )
    return ReverseCallPlanState(
        state.iteration + 1,
        all_known,
        (),
        ReverseCallStatus.FIXED_POINT,
    )


def reverse_call_query(
    coordinate: ReusableWorkflowCoordinate, extension_family: str
) -> str:
    """Return one frozen anchored reverse-call query child."""

    if extension_family not in {"yml", "yaml"}:
        raise ValueError("unsupported workflow extension family")
    return (
        f'"{coordinate.literal_prefix}" '
        f"path:/.github/workflows/*.{extension_family}"
    )
