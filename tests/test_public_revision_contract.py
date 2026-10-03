from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "data/evidence"
BOUNDED = EVIDENCE / "bounded_measurement"
DISCREPANCY = EVIDENCE / "lock_discrepancy"
ADVISORY = EVIDENCE / "revision_v1/advisory"


def test_evidence_inventory_is_complete_and_hash_bound() -> None:
    inventory_path = EVIDENCE / "SHA256SUMS"
    declared: dict[str, str] = {}
    for line in inventory_path.read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", maxsplit=1)
        assert relative not in declared
        declared[relative] = digest
    actual_paths = {
        path.relative_to(EVIDENCE).as_posix()
        for path in EVIDENCE.rglob("*")
        if path.is_file() and path != inventory_path
    }
    assert set(declared) == actual_paths
    for relative, digest in declared.items():
        assert hashlib.sha256((EVIDENCE / relative).read_bytes()).hexdigest() == digest


def test_evidence_inventory_has_the_expected_groups() -> None:
    groups = {path.relative_to(EVIDENCE).parts[0] for path in EVIDENCE.rglob("*") if path.is_file()}
    assert groups == {
        "SHA256SUMS",
        "bounded_measurement",
        "lock_discrepancy",
        "revision_v1",
        "revision_v1_human_benchmark_diffs.parquet",
        "revision_v1_human_benchmark_replay.parquet",
    }
    assert {path.name for path in (ROOT / "configs/revision_v1").glob("*.yaml")} == {
        "evidence_ledger.yaml",
        "human_benchmarks.yaml",
        "methodology.yaml",
    }
    assert not list(ROOT.rglob("*.response.body"))
    assert not list(ROOT.rglob("authorization.json"))


def test_reference_case_table_counts() -> None:
    cases = pl.read_csv(BOUNDED / "lock_path_reference_cases.csv")
    assert cases.height == 36
    counts = dict(cases["human_class"].value_counts().iter_rows())
    assert counts == {"qualifies": 17, "does_not_qualify": 16, "not_assessable": 3}
    classifications = pl.read_csv(BOUNDED / "lock_path_classifications.csv")
    overall = classifications.filter(pl.col("ecosystem") == "overall").row(0, named=True)
    assert (overall["qualifying"], overall["not_qualifying"], overall["not_assessable"]) == (
        17,
        16,
        3,
    )
    bounded_positive = cases.filter(
        (pl.col("human_class") == "qualifies") & (pl.col("bounded_class") == "POSITIVE")
    )
    assert bounded_positive.height == 7


def test_replay_modes_and_classifications() -> None:
    replay = pl.read_parquet(EVIDENCE / "revision_v1_human_benchmark_replay.parquet")
    differences = pl.read_parquet(EVIDENCE / "revision_v1_human_benchmark_diffs.parquet")
    assert replay.height == 36
    modes = dict(replay["mapping_status"].value_counts().iter_rows())
    assert modes == {"READY": 25, "FROZEN_API_EVIDENCE": 11}
    joined = replay.join(differences, on="case_id", how="inner")
    assert joined.height == 36
    ready = joined.filter(pl.col("mapping_status") == "READY")
    positives = ready.filter(pl.col("expected_human_classification") == "POSITIVE")
    negatives = ready.filter(pl.col("expected_human_classification") == "NEGATIVE")
    unknown = ready.filter(pl.col("expected_human_classification").is_null())
    assert positives.height == 10
    assert positives.filter(pl.col("classification") == "POSITIVE").height == 10
    assert negatives.height == 12
    assert negatives.filter(pl.col("classification") == "POSITIVE").height == 0
    assert unknown.height == 3
    carried = joined.filter(pl.col("mapping_status") == "FROZEN_API_EVIDENCE")
    assert carried.filter(pl.col("classification") == "POSITIVE").height == 7
    assert carried.filter(pl.col("classification") == "NEGATIVE").height == 4


def test_lock_discrepancy_counts() -> None:
    pairs = pl.read_parquet(DISCREPANCY / "lock_discrepancy_pairs.parquet")
    assert pairs.height == 286
    assert pairs.filter(pl.col("outcome") == "REPLAY_INDETERMINATE").height == 8
    assert pairs.filter(pl.col("outcome") == "BOUNDED_POSITIVE_REPLAY_NEGATIVE").height == 0
    pooled = pairs.filter(
        pl.col("ecosystem").is_in(["npm", "PyPI"])
        & (pl.col("window_stratum") != "structurally_negative")
    )
    assert pooled.height == 50
    assert pooled.filter(pl.col("outcome") == "BOUNDED_NEGATIVE_REPLAY_POSITIVE").height == 13
    assert pooled.filter(pl.col("outcome") == "REPLAY_INDETERMINATE").height == 0
    summary = pl.read_csv(DISCREPANCY / "lock_discrepancy_summary.csv")
    headline = summary.filter(pl.col("scope") == "headline").row(0, named=True)
    assert (headline["n_pairs"], headline["n_disagree"], headline["n_determinate"]) == (50, 13, 50)
    assert headline["n_bounded_positive_replay_negative"] == 0
    total = summary.filter(pl.col("scope") == "all_pairs").row(0, named=True)
    assert (total["n_pairs"], total["n_disagree"], total["n_replay_indeterminate"]) == (286, 13, 8)


def test_advisory_fixed_event_table_matches_entries_and_reported_counts() -> None:
    spec = importlib.util.spec_from_file_location(
        "advisory_fixed_event_script", ROOT / "scripts/36_advisory_fixed_event_by_record_type.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entries = pl.read_parquet(ADVISORY / "advisory_entries.parquet")
    assert entries.height == 296_685
    rebuilt = module.fixed_event_by_record_type(entries)
    shipped = pl.read_csv(ADVISORY / "advisory_fixed_event_by_record_type.csv")
    assert rebuilt.equals(shipped)
    expected = {
        ("osv-bulk", "npm"): (224_893, 7_072, 216_200, 8_693, 7_046),
        ("osv-bulk", "Maven"): (11_867, 10_145, 2, 11_865, 10_145),
        ("osv-bulk", "PyPI"): (28_810, 15_648, 11_510, 17_300, 15_643),
        ("github-advisory-database", "npm"): (8_689, 7_044, 0, 8_689, 7_044),
        ("github-advisory-database", "Maven"): (11_861, 10_140, 0, 11_861, 10_140),
        ("github-advisory-database", "PyPI"): (10_565, 9_776, 0, 10_565, 9_776),
    }
    for row in shipped.iter_rows(named=True):
        observed = (
            row["entries"],
            row["entries_with_fixed"],
            row["mal_entries"],
            row["entries_without_mal"],
            row["entries_with_fixed_without_mal"],
        )
        assert observed == expected[(row["source"], row["ecosystem"])]
    osv_npm = shipped.filter((pl.col("source") == "osv-bulk") & (pl.col("ecosystem") == "npm"))
    assert osv_npm["fixed_percent"].item() == 3.1
    assert osv_npm["fixed_percent_without_mal"].item() == 81.1


def test_documented_modules_are_present() -> None:
    for relative in (
        "src/sbomtrail/scope_audit.py",
        "src/sbomtrail/stats.py",
        "src/sbomtrail/revision/local_git.py",
        "src/sbomtrail/revision/dependency_history.py",
        "src/sbomtrail/revision/human_benchmark_replay.py",
        "src/sbomtrail/revision/lock_discrepancy.py",
        "src/sbomtrail/revision/advisory.py",
        "src/sbomtrail/revision/advisory_outputs.py",
        "scripts/33_revision_history_benchmark.py",
        "scripts/35_revision_lock_discrepancy.py",
    ):
        assert (ROOT / relative).is_file(), relative
