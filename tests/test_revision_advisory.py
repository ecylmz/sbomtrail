from __future__ import annotations

import pytest

from sbomtrail.revision.advisory import (
    AdvisoryNormalizationError,
    DiscrepancyCategory,
    decompose_cross_source_discrepancies,
    load_advisory_policy,
    map_cross_source_entries,
    normalize_osv_records,
    normalize_package_name,
    select_worked_examples,
)


def _record(
    identifier: str,
    *,
    ecosystem: str = "npm",
    package: str = "@Scope/Package",
    aliases: list[str] | None = None,
    events: list[dict[str, str]] | None = None,
    versions: list[str] | None = None,
    withdrawn: str | None = None,
) -> dict[str, object]:
    record: dict[str, object] = {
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
    if withdrawn is not None:
        record["withdrawn"] = withdrawn
    return record


def test_policy_and_package_normalization_are_exact() -> None:
    policy = load_advisory_policy()
    assert policy.exclude_withdrawn is True
    assert normalize_package_name("npm", " @Scope/Name ") == "@scope/name"
    assert normalize_package_name("PyPI", " Some_Package.Name ") == "some-package-name"
    assert normalize_package_name("Maven", " org.Example : Artifact ") == "org.Example:Artifact"
    with pytest.raises(AdvisoryNormalizationError, match="groupId:artifactId"):
        normalize_package_name("Maven", "artifact-only")


def test_osv_normalization_excludes_withdrawn_and_preserves_event_order() -> None:
    entries = normalize_osv_records(
        "osv-bulk",
        [
            _record(
                "OSV-1",
                aliases=["CVE-1"],
                events=[{"introduced": "0"}, {"fixed": "2.0.0"}],
                versions=["1.1.0", "1.0.0", "1.0.0"],
            ),
            _record("OSV-2", withdrawn="2026-01-01T00:00:00Z"),
        ],
    )
    assert len(entries) == 1
    entry = entries[0]
    assert entry.identifiers == ("CVE-1", "OSV-1")
    assert entry.normalized_package_name == "@scope/package"
    assert [(event.kind, event.value) for event in entry.ranges[0].events] == [
        ("introduced", "0"),
        ("fixed", "2.0.0"),
    ]
    assert entry.versions == ("1.0.0", "1.1.0")
    assert entry.has_explicit_fixed_event is True
    assert len(entry.duplicate_signature) == 64
    assert entry.normalized_events_json == (
        '{"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.0.0"}],'
        '"repo":null,"type":"SEMVER"}],"versions":["1.0.0","1.1.0"]}'
    )


def test_package_less_git_affected_entry_is_outside_package_unit() -> None:
    record = {
        "id": "OSV-GIT-ONLY",
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://example.test/repository",
                        "events": [{"introduced": "0"}],
                    }
                ]
            }
        ],
    }
    assert normalize_osv_records("osv-bulk", (record,)) == ()


def test_all_target_ecosystems_parse_and_range_order_is_scientific_data() -> None:
    records = [
        _record("OSV-NPM", ecosystem="npm", package="Left_Pad"),
        _record("OSV-MVN", ecosystem="Maven", package=" org.Example : Artifact "),
        _record("OSV-PYPI", ecosystem="PyPI", package="Some_Package.Name"),
    ]
    entries = normalize_osv_records("osv-bulk", records)
    assert {(entry.ecosystem, entry.normalized_package_name) for entry in entries} == {
        ("npm", "left_pad"),
        ("Maven", "org.Example:Artifact"),
        ("PyPI", "some-package-name"),
    }

    ordered = _record("OSV-ORDER")
    affected = ordered["affected"]
    assert isinstance(affected, list)
    affected[0]["ranges"] = [
        {"type": "GIT", "repo": "https://example.invalid/r", "events": [{"limit": "b"}]},
        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2"}]},
    ]
    range_entry = normalize_osv_records("osv-bulk", [ordered])[0]
    assert [range_.range_type for range_ in range_entry.ranges] == ["GIT", "SEMVER"]


def test_source_local_alias_dsu_and_cross_source_mapping_require_package_match() -> None:
    osv = normalize_osv_records(
        "osv-bulk",
        [
            _record("OSV-1", aliases=["CVE-1"]),
            _record("OSV-2", aliases=["CVE-1"]),
        ],
    )
    assert osv[0].alias_component_id == osv[1].alias_component_id
    ghad_match = normalize_osv_records(
        "github-advisory-database", [_record("GHSA-1", aliases=["CVE-1"])]
    )
    ghad_other_package = normalize_osv_records(
        "github-advisory-database",
        [_record("GHSA-2", aliases=["CVE-1"], package="different")],
    )
    mapped = map_cross_source_entries((*osv, *ghad_match, *ghad_other_package))
    assert {entry.cross_source_mapping_id for entry in mapped[:3]} != {None}
    assert mapped[3].cross_source_mapping_id is None


def test_discrepancy_decomposition_and_worked_example_selection_are_deterministic() -> None:
    osv_alpha = normalize_osv_records(
        "osv-bulk",
        [_record("OSV-A", aliases=["CVE-A"], package="alpha", versions=["1.0.0"])],
    )
    ghad_alpha = normalize_osv_records(
        "github-advisory-database",
        [
            _record(
                "GHSA-A",
                aliases=["CVE-A"],
                package="alpha",
                events=[{"introduced": "0"}, {"fixed": "1.1.0"}],
            )
        ],
    )
    osv_zeta = normalize_osv_records(
        "osv-bulk", [_record("OSV-Z", aliases=["CVE-Z"], package="zeta", versions=["1"])]
    )
    ghad_zeta = normalize_osv_records(
        "github-advisory-database",
        [_record("GHSA-Z", aliases=["CVE-Z"], package="zeta", events=[{"fixed": "2"}])],
    )
    discrepancies = decompose_cross_source_discrepancies(
        (*ghad_zeta, *osv_alpha, *osv_zeta, *ghad_alpha)
    )
    alpha = next(item for item in discrepancies if item.normalized_package_name == "alpha")
    assert DiscrepancyCategory.AFFECTED_RANGE_TYPE in alpha.categories
    assert DiscrepancyCategory.FIXED_EVENTS in alpha.categories
    assert DiscrepancyCategory.VERSIONS_ONLY in alpha.categories
    examples = select_worked_examples(discrepancies)
    fixed = next(item for item in examples if item.category is DiscrepancyCategory.FIXED_EVENTS)
    assert fixed.normalized_package_name == "alpha"
    assert fixed.connected_identifier == "CVE-A"


def test_unmapped_records_are_not_labeled_missing_or_incorrect() -> None:
    entries = normalize_osv_records("osv-bulk", [_record("OSV-ONLY")])
    assert map_cross_source_entries(entries)[0].cross_source_mapping_id is None
    assert decompose_cross_source_discrepancies(entries) == ()


def test_boolean_state_comparison_is_not_confounded_by_record_multiplicity() -> None:
    osv = normalize_osv_records(
        "osv-bulk",
        [
            _record("OSV-ONE", aliases=["CVE-SAME"], package="same"),
            _record("OSV-TWO", aliases=["CVE-SAME"], package="same"),
        ],
    )
    ghad = normalize_osv_records(
        "github-advisory-database",
        [_record("GHSA-ONE", aliases=["CVE-SAME"], package="same")],
    )
    discrepancy = decompose_cross_source_discrepancies((*osv, *ghad))[0]
    assert DiscrepancyCategory.RECORD_GRANULARITY in discrepancy.categories
    assert DiscrepancyCategory.WITHDRAWN_STATE not in discrepancy.categories
    assert DiscrepancyCategory.VERSIONS_ONLY not in discrepancy.categories


def test_invalid_osv_event_is_rejected() -> None:
    with pytest.raises(AdvisoryNormalizationError, match="exactly one"):
        normalize_osv_records(
            "osv-bulk",
            [_record("OSV-BAD", events=[{"introduced": "0", "fixed": "1"}])],
        )
