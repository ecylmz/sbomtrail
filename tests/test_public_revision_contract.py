from __future__ import annotations

import hashlib
import json
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[1]


def test_frozen_compatibility_outputs_match_declared_hashes() -> None:
    expected = {
        "revision_v1_human_benchmark_diffs.parquet": (
            "5be619b1c7a4cf1e333de259979b5f5bf5c5c0febf68424d90b598c9339d9b5a"
        ),
        "revision_v1_human_benchmark_replay.parquet": (
            "6662d24392a7f20e7faf2b346622553a9b91ef37668bad2abae1cdf965bd69cb"
        ),
    }
    for name, digest in expected.items():
        path = ROOT / "data/evidence" / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


def test_evidence_inventory_is_complete_and_hash_bound() -> None:
    evidence = ROOT / "data/evidence"
    inventory_path = evidence / "SHA256SUMS"
    declared: dict[str, str] = {}
    for line in inventory_path.read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", maxsplit=1)
        assert relative not in declared
        declared[relative] = digest
    actual_paths = {
        path.relative_to(evidence).as_posix()
        for path in evidence.rglob("*")
        if path.is_file() and path != inventory_path
    }
    assert set(declared) == actual_paths
    for relative, digest in declared.items():
        assert hashlib.sha256((evidence / relative).read_bytes()).hexdigest() == digest


def test_public_package_contains_scientific_contract_and_no_cached_bodies() -> None:
    required = {
        "methodology.yaml",
        "generator_registry.yaml",
        "discovery_queries.yaml",
        "evidence_ledger.yaml",
        "human_benchmarks.yaml",
        "feasibility_frontier.yaml",
    }
    assert {path.name for path in (ROOT / "configs/revision_v1").glob("*.yaml")} == required
    assert not list(ROOT.rglob("*.response.body"))
    assert not list(ROOT.rglob("authorization.json"))


def test_fresh_repository_ledger_is_hash_bound_and_fail_closed() -> None:
    root = ROOT / "data/evidence/revision_v1/repositories"
    expected = {
        "manifest.json": "8b949da09dca7b6e6afcbdd9b2f757670518159b28c2a1781659b465791564d7",
        "repository_snapshot.parquet": (
            "050dc567a3501ded02129444dbf75ae6d61c1cd25414a4c431fd3050ec76e33a"
        ),
        "repository_source_membership.parquet": (
            "911d855725edc0c942beacb12060ddd4c57714c720e4d7ebc397f830591ba130"
        ),
    }
    for name, digest in expected.items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["state_counts"] == {
        "ELIGIBLE": 318,
        "EXCLUDED": 12,
        "INDETERMINATE": 2,
    }
    frame = pl.read_parquet(root / "repository_snapshot.parquet")
    eligible = frame.filter(pl.col("state") == "ELIGIBLE")
    assert eligible["pinned_default_tip_sha"].str.len_chars().eq(40).all()
    assert frame.filter(pl.col("state") == "INDETERMINATE").height == 2


def test_documented_stage_modules_are_present() -> None:
    module_dir = ROOT / "src/sbomtrail/revision"
    for stem in (
        "discovery",
        "github_discovery",
        "repository",
        "repository_retrieval",
        "workflow",
        "indirect_workflow",
        "invocation",
        "temporal",
        "local_git",
        "dependency_history",
        "advisory",
        "evidence_ledger",
    ):
        assert (module_dir / f"{stem}.py").is_file()
