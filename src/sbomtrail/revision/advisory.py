"""Deterministic, source-neutral advisory normalization and decomposition.

The functions operate on pinned OSV-schema records supplied by callers.  They
do not fetch advisory data and never interpret a representation difference as
evidence that either source is more correct.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from sbomtrail.config import find_repository_root, load_yaml_mapping
from sbomtrail.revision.evidence_ledger import canonical_json, stable_record_id

SUPPORTED_ECOSYSTEMS: Final = frozenset({"npm", "Maven", "PyPI"})
EVENT_KINDS: Final = ("introduced", "fixed", "last_affected", "limit")
_PYPI_SEPARATOR = re.compile(r"[-_.]+")


class AdvisoryNormalizationError(ValueError):
    """Raised when an advisory record violates the frozen normalization contract."""


class DiscrepancyCategory(StrEnum):
    AFFECTED_RANGE_TYPE = "AFFECTED_RANGE_TYPE_DIFFERENCE"
    INTRODUCED_EVENTS = "INTRODUCED_EVENTS_DIFFERENCE"
    FIXED_EVENTS = "FIXED_EVENTS_DIFFERENCE"
    LAST_AFFECTED_EVENTS = "LAST_AFFECTED_EVENTS_DIFFERENCE"
    LIMIT_EVENTS = "LIMIT_EVENTS_DIFFERENCE"
    VERSIONS_ONLY = "VERSIONS_ONLY_REPRESENTATION_DIFFERENCE"
    WITHDRAWN_STATE = "WITHDRAWN_STATE_DIFFERENCE"
    RECORD_GRANULARITY = "RECORD_GRANULARITY_DIFFERENCE"
    MATCHED_NO_DECLARED_DIFFERENCE = "MATCHED_NO_DECLARED_DIFFERENCE"


@dataclass(frozen=True)
class AdvisoryPolicy:
    sources: frozenset[str]
    ecosystems: frozenset[str]
    exclude_withdrawn: bool
    require_alias_connected_identifier: bool
    require_normalized_package_match: bool


@dataclass(frozen=True, order=True)
class NormalizedEvent:
    kind: str
    value: str


@dataclass(frozen=True)
class NormalizedRange:
    range_type: str
    repo: str | None
    events: tuple[NormalizedEvent, ...]


@dataclass(frozen=True)
class NormalizedAdvisoryEntry:
    advisory_entry_id: str
    advisory_source: str
    source_advisory_id: str
    identifiers: tuple[str, ...]
    withdrawn: bool
    ecosystem: str
    normalized_package_name: str
    affected_entry_index: int
    ranges: tuple[NormalizedRange, ...]
    versions: tuple[str, ...]
    duplicate_signature: str
    alias_component_id: str
    cross_source_mapping_id: str | None = None

    @property
    def aliases_json(self) -> str:
        return canonical_json(list(self.identifiers))

    @property
    def normalized_events_json(self) -> str:
        return canonical_json(
            {
                "ranges": [
                    {
                        "events": [{event.kind: event.value} for event in range_.events],
                        "repo": range_.repo,
                        "type": range_.range_type,
                    }
                    for range_ in self.ranges
                ],
                "versions": list(self.versions),
            }
        )

    @property
    def versions_only_representation(self) -> bool:
        return bool(self.versions) and not self.ranges

    @property
    def has_explicit_fixed_event(self) -> bool:
        return any(event.kind == "fixed" for range_ in self.ranges for event in range_.events)


@dataclass(frozen=True)
class AdvisoryDiscrepancy:
    mapping_id: str
    ecosystem: str
    normalized_package_name: str
    connected_identifier: str
    source_names: tuple[str, ...]
    categories: tuple[DiscrepancyCategory, ...]


@dataclass(frozen=True)
class WorkedExample:
    category: DiscrepancyCategory
    ecosystem: str
    normalized_package_name: str
    connected_identifier: str
    mapping_id: str


def load_advisory_policy(path: Path | None = None) -> AdvisoryPolicy:
    """Load the frozen advisory-processing policy from revision methodology."""
    config_path = path or find_repository_root() / "configs/revision_v1/methodology.yaml"
    root = load_yaml_mapping(config_path)
    raw = _mapping(root.get("advisory_processing"), "advisory_processing")
    cross = _mapping(raw.get("cross_source_mapping"), "cross_source_mapping")
    sources = frozenset(_strings(raw.get("sources"), "advisory_processing.sources"))
    ecosystems = frozenset(_strings(raw.get("ecosystems"), "advisory_processing.ecosystems"))
    if ecosystems != SUPPORTED_ECOSYSTEMS:
        raise AdvisoryNormalizationError(f"unexpected advisory ecosystems: {sorted(ecosystems)}")
    return AdvisoryPolicy(
        sources=sources,
        ecosystems=ecosystems,
        exclude_withdrawn=_boolean(raw.get("exclude_withdrawn"), "exclude_withdrawn"),
        require_alias_connected_identifier=_boolean(
            cross.get("require_alias_connected_identifier"),
            "require_alias_connected_identifier",
        ),
        require_normalized_package_match=_boolean(
            cross.get("require_normalized_package_match"), "require_normalized_package_match"
        ),
    )


def normalize_package_name(ecosystem: str, name: str) -> str:
    """Apply the exact ecosystem-specific package-name rule in Amendment 004."""
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise AdvisoryNormalizationError(f"unsupported ecosystem: {ecosystem!r}")
    stripped = name.strip()
    if not stripped:
        raise AdvisoryNormalizationError("package name must not be empty")
    if ecosystem == "npm":
        normalized = stripped.lower()
        if normalized.startswith("@") and normalized.count("/") != 1:
            raise AdvisoryNormalizationError("scoped npm names require one scope separator")
        return normalized
    if ecosystem == "PyPI":
        return _PYPI_SEPARATOR.sub("-", stripped).lower()
    parts = stripped.split(":")
    if len(parts) != 2 or any(not part.strip() for part in parts):
        raise AdvisoryNormalizationError("Maven package names require groupId:artifactId")
    return ":".join(part.strip() for part in parts)


def normalize_osv_records(
    advisory_source: str,
    records: Iterable[Mapping[str, Any]],
    *,
    policy: AdvisoryPolicy | None = None,
) -> tuple[NormalizedAdvisoryEntry, ...]:
    """Normalize non-withdrawn target-ecosystem affected entries from OSV-schema records."""
    active_policy = policy or load_advisory_policy()
    if advisory_source not in active_policy.sources:
        raise AdvisoryNormalizationError(f"source is not declared: {advisory_source!r}")
    entries: list[NormalizedAdvisoryEntry] = []
    for record in records:
        entries.extend(_normalize_record(advisory_source, record, active_policy))
    assigned = assign_source_local_alias_components(entries)
    return tuple(
        sorted(
            assigned,
            key=lambda entry: (
                entry.advisory_source,
                entry.source_advisory_id,
                entry.affected_entry_index,
                entry.advisory_entry_id,
            ),
        )
    )


def assign_source_local_alias_components(
    entries: Iterable[NormalizedAdvisoryEntry],
) -> tuple[NormalizedAdvisoryEntry, ...]:
    """Assign deterministic connected-component IDs within each advisory source."""
    materialized = tuple(entries)
    dsu = _DisjointSet()
    identifier_entries: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, entry in enumerate(materialized):
        dsu.add(index)
        for identifier in entry.identifiers:
            identifier_entries[(entry.advisory_source, identifier)].append(index)
    for indexes in identifier_entries.values():
        for index in indexes[1:]:
            dsu.union(indexes[0], index)
    members: dict[int, list[int]] = defaultdict(list)
    for index in range(len(materialized)):
        members[dsu.find(index)].append(index)
    component_ids: dict[int, str] = {}
    for root, indexes in members.items():
        identifiers = sorted(
            {value for index in indexes for value in materialized[index].identifiers}
        )
        component_ids[root] = stable_record_id(
            "source_local_alias_component",
            {"identifiers": identifiers, "source": materialized[indexes[0]].advisory_source},
        )
    return tuple(
        replace(entry, alias_component_id=component_ids[dsu.find(index)])
        for index, entry in enumerate(materialized)
    )


def map_cross_source_entries(
    entries: Iterable[NormalizedAdvisoryEntry],
) -> tuple[NormalizedAdvisoryEntry, ...]:
    """Map entries only through a shared identifier and normalized package identity."""
    materialized = tuple(entries)
    dsu = _DisjointSet()
    by_package_identifier: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for index in range(len(materialized)):
        dsu.add(index)
    by_local_component: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for index, entry in enumerate(materialized):
        by_local_component[
            (entry.ecosystem, entry.normalized_package_name, entry.alias_component_id)
        ].append(index)
    for indexes in by_local_component.values():
        for index in indexes[1:]:
            dsu.union(indexes[0], index)
    for index, entry in enumerate(materialized):
        for identifier in entry.identifiers:
            by_package_identifier[
                (entry.ecosystem, entry.normalized_package_name, identifier)
            ].append(index)
    for indexes in by_package_identifier.values():
        for left_position, left in enumerate(indexes):
            for right in indexes[left_position + 1 :]:
                if materialized[left].advisory_source != materialized[right].advisory_source:
                    dsu.union(left, right)
    members: dict[int, list[int]] = defaultdict(list)
    for index in range(len(materialized)):
        members[dsu.find(index)].append(index)
    mapping_ids: dict[int, str | None] = {}
    for root, indexes in members.items():
        sources = {materialized[index].advisory_source for index in indexes}
        if len(sources) < 2:
            mapping_ids[root] = None
            continue
        identifiers = _cross_source_identifiers(materialized[index] for index in indexes)
        if not identifiers:
            raise AdvisoryNormalizationError("cross-source component lost its connected identifier")
        first = materialized[indexes[0]]
        mapping_ids[root] = stable_record_id(
            "cross_source_advisory_mapping",
            {
                "connected_identifiers": identifiers,
                "ecosystem": first.ecosystem,
                "package": first.normalized_package_name,
                "sources": sorted(sources),
            },
        )
    return tuple(
        replace(entry, cross_source_mapping_id=mapping_ids[dsu.find(index)])
        for index, entry in enumerate(materialized)
    )


def decompose_cross_source_discrepancies(
    entries: Iterable[NormalizedAdvisoryEntry],
) -> tuple[AdvisoryDiscrepancy, ...]:
    """Compare mapped source representations without making correctness claims."""
    mapped = map_cross_source_entries(entries)
    groups: dict[str, list[NormalizedAdvisoryEntry]] = defaultdict(list)
    for entry in mapped:
        if entry.cross_source_mapping_id is not None:
            groups[entry.cross_source_mapping_id].append(entry)
    result: list[AdvisoryDiscrepancy] = []
    for mapping_id, group in groups.items():
        by_source: dict[str, list[NormalizedAdvisoryEntry]] = defaultdict(list)
        for entry in group:
            by_source[entry.advisory_source].append(entry)
        source_names = tuple(sorted(by_source))
        representations = [_source_representation(by_source[source]) for source in source_names]
        categories = _representation_categories(representations)
        identifiers = _cross_source_identifiers(group)
        first = group[0]
        result.append(
            AdvisoryDiscrepancy(
                mapping_id=mapping_id,
                ecosystem=first.ecosystem,
                normalized_package_name=first.normalized_package_name,
                connected_identifier=identifiers[0],
                source_names=source_names,
                categories=categories,
            )
        )
    return tuple(
        sorted(
            result,
            key=lambda item: (
                item.ecosystem,
                item.normalized_package_name,
                item.connected_identifier,
                item.mapping_id,
            ),
        )
    )


def select_worked_examples(
    discrepancies: Iterable[AdvisoryDiscrepancy],
) -> tuple[WorkedExample, ...]:
    """Choose the lexicographically first public package/identifier per category."""
    candidates: dict[DiscrepancyCategory, list[AdvisoryDiscrepancy]] = defaultdict(list)
    for discrepancy in discrepancies:
        for category in discrepancy.categories:
            if category is not DiscrepancyCategory.MATCHED_NO_DECLARED_DIFFERENCE:
                candidates[category].append(discrepancy)
    examples: list[WorkedExample] = []
    for category in sorted(candidates, key=str):
        selected = min(
            candidates[category],
            key=lambda item: (
                item.normalized_package_name,
                item.connected_identifier,
                item.ecosystem,
                item.mapping_id,
            ),
        )
        examples.append(
            WorkedExample(
                category=category,
                ecosystem=selected.ecosystem,
                normalized_package_name=selected.normalized_package_name,
                connected_identifier=selected.connected_identifier,
                mapping_id=selected.mapping_id,
            )
        )
    return tuple(examples)


def _normalize_record(
    source: str, record: Mapping[str, Any], policy: AdvisoryPolicy
) -> tuple[NormalizedAdvisoryEntry, ...]:
    record_id = _nonempty_string(record.get("id"), "record.id")
    withdrawn = record.get("withdrawn") is not None
    if withdrawn and policy.exclude_withdrawn:
        return ()
    aliases_raw = record.get("aliases", [])
    aliases = _strings(aliases_raw, f"{record_id}.aliases")
    identifiers = tuple(
        sorted({record_id, *(_nonempty_string(value, "alias") for value in aliases)})
    )
    affected = record.get("affected", [])
    if not isinstance(affected, Sequence) or isinstance(affected, (str, bytes)):
        raise AdvisoryNormalizationError(f"{record_id}.affected must be a sequence")
    result: list[NormalizedAdvisoryEntry] = []
    for index, raw_entry in enumerate(affected):
        entry = _mapping(raw_entry, f"{record_id}.affected[{index}]")
        package_value = entry.get("package")
        if package_value is None:
            # OSV permits package-less Git-range entries. The frozen scientific
            # unit is a package affected entry, so these are counted upstream as
            # source-structure diagnostics but do not become package evidence.
            continue
        package = _mapping(package_value, f"{record_id}.affected[{index}].package")
        ecosystem = _nonempty_string(package.get("ecosystem"), "package.ecosystem")
        if ecosystem not in policy.ecosystems:
            continue
        package_name = normalize_package_name(
            ecosystem, _nonempty_string(package.get("name"), "package.name")
        )
        ranges = _normalize_ranges(entry.get("ranges", []), record_id, index)
        versions = tuple(
            sorted(
                {
                    _nonempty_string(version, f"{record_id}.affected[{index}].versions")
                    for version in _strings(
                        entry.get("versions", []), f"{record_id}.affected[{index}].versions"
                    )
                }
            )
        )
        signature_payload = {
            "ecosystem": ecosystem,
            "package": package_name,
            "ranges": _ranges_payload(ranges),
            "source": source,
            "versions": list(versions),
            "withdrawn": withdrawn,
        }
        natural_key = {
            "affected_entry_index": index,
            "source": source,
            "source_advisory_id": record_id,
        }
        result.append(
            NormalizedAdvisoryEntry(
                advisory_entry_id=stable_record_id("advisory_entry", natural_key),
                advisory_source=source,
                source_advisory_id=record_id,
                identifiers=identifiers,
                withdrawn=withdrawn,
                ecosystem=ecosystem,
                normalized_package_name=package_name,
                affected_entry_index=index,
                ranges=ranges,
                versions=versions,
                duplicate_signature=stable_record_id(
                    "advisory_duplicate_signature", signature_payload
                ),
                alias_component_id="",
            )
        )
    return tuple(result)


def _normalize_ranges(
    value: Any, record_id: str, affected_index: int
) -> tuple[NormalizedRange, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise AdvisoryNormalizationError(
            f"{record_id}.affected[{affected_index}].ranges must be a sequence"
        )
    ranges: list[NormalizedRange] = []
    for range_index, raw_range in enumerate(value):
        range_ = _mapping(raw_range, f"{record_id}.ranges[{range_index}]")
        range_type = _nonempty_string(range_.get("type"), "range.type").upper()
        repo_value = range_.get("repo")
        repo = None if repo_value is None else _nonempty_string(repo_value, "range.repo")
        events_raw = range_.get("events", [])
        if not isinstance(events_raw, Sequence) or isinstance(events_raw, (str, bytes)):
            raise AdvisoryNormalizationError("range.events must be a sequence")
        events: list[NormalizedEvent] = []
        for event_index, raw_event in enumerate(events_raw):
            event = _mapping(raw_event, f"{record_id}.ranges[{range_index}].events[{event_index}]")
            present = [kind for kind in EVENT_KINDS if kind in event]
            unknown = set(event) - set(EVENT_KINDS)
            if len(present) != 1 or unknown:
                raise AdvisoryNormalizationError(
                    "each range event requires exactly one supported event key"
                )
            kind = present[0]
            events.append(NormalizedEvent(kind, _nonempty_string(event[kind], f"event.{kind}")))
        ranges.append(NormalizedRange(range_type, repo, tuple(events)))
    return tuple(ranges)


def _ranges_payload(ranges: Sequence[NormalizedRange]) -> list[dict[str, Any]]:
    return [
        {
            "events": [{event.kind: event.value} for event in range_.events],
            "repo": range_.repo,
            "type": range_.range_type,
        }
        for range_ in ranges
    ]


def _source_representation(entries: Sequence[NormalizedAdvisoryEntry]) -> dict[str, Any]:
    return {
        "range_types": sorted({range_.range_type for entry in entries for range_ in entry.ranges}),
        **{
            f"{kind}_events": sorted(
                {
                    event.value
                    for entry in entries
                    for range_ in entry.ranges
                    for event in range_.events
                    if event.kind == kind
                }
            )
            for kind in EVENT_KINDS
        },
        "versions_only": sorted({entry.versions_only_representation for entry in entries}),
        "withdrawn": sorted({entry.withdrawn for entry in entries}),
        "record_count": len({entry.source_advisory_id for entry in entries}),
        "entry_count": len(entries),
    }


def _cross_source_identifiers(entries: Iterable[NormalizedAdvisoryEntry]) -> list[str]:
    sources_by_identifier: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        for identifier in entry.identifiers:
            sources_by_identifier[identifier].add(entry.advisory_source)
    return sorted(
        identifier for identifier, sources in sources_by_identifier.items() if len(sources) >= 2
    )


def _representation_categories(
    representations: Sequence[Mapping[str, Any]],
) -> tuple[DiscrepancyCategory, ...]:
    comparisons = (
        ("range_types", DiscrepancyCategory.AFFECTED_RANGE_TYPE),
        ("introduced_events", DiscrepancyCategory.INTRODUCED_EVENTS),
        ("fixed_events", DiscrepancyCategory.FIXED_EVENTS),
        ("last_affected_events", DiscrepancyCategory.LAST_AFFECTED_EVENTS),
        ("limit_events", DiscrepancyCategory.LIMIT_EVENTS),
        ("versions_only", DiscrepancyCategory.VERSIONS_ONLY),
        ("withdrawn", DiscrepancyCategory.WITHDRAWN_STATE),
    )
    categories = [
        category
        for key, category in comparisons
        if len({canonical_json(representation[key]) for representation in representations}) > 1
    ]
    granularities = {
        (representation["record_count"], representation["entry_count"])
        for representation in representations
    }
    if len(granularities) > 1:
        categories.append(DiscrepancyCategory.RECORD_GRANULARITY)
    if not categories:
        categories.append(DiscrepancyCategory.MATCHED_NO_DECLARED_DIFFERENCE)
    return tuple(categories)


class _DisjointSet:
    def __init__(self) -> None:
        self._parent: dict[int, int] = {}

    def add(self, value: int) -> None:
        self._parent.setdefault(value, value)

    def find(self, value: int) -> int:
        parent = self._parent[value]
        if parent != value:
            self._parent[value] = self.find(parent)
        return self._parent[value]

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self._parent[max(left_root, right_root)] = min(left_root, right_root)


def _mapping(value: Any, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise AdvisoryNormalizationError(f"{location} must be a string-keyed mapping")
    return value


def _strings(value: Any, location: str) -> Sequence[str]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise AdvisoryNormalizationError(f"{location} must be a sequence")
    if not all(isinstance(item, str) for item in value):
        raise AdvisoryNormalizationError(f"{location} must contain strings")
    return value


def _nonempty_string(value: Any, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryNormalizationError(f"{location} must be a non-empty string")
    return value.strip()


def _boolean(value: Any, location: str) -> bool:
    if not isinstance(value, bool):
        raise AdvisoryNormalizationError(f"{location} must be bool")
    return value
