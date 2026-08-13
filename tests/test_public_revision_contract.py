from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_frozen_compatibility_outputs_match_declared_hashes() -> None:
    expected = {
        "revision_v1_human_benchmark_diffs.parquet": (
            "5be619b1c7a4cf1e333de259979b5f5bf5c5c0febf68424d90b598c9339d9b5a"
        ),
        "revision_v1_human_benchmark_replay.parquet": (
            "f167129c6fab526a73d50f145efb654ec85a52d2c18a24009481e6c2f0a65736"
        ),
    }
    for name, digest in expected.items():
        path = ROOT / "data/evidence" / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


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


def test_documented_stage_modules_are_present() -> None:
    module_dir = ROOT / "src/sbomtrail/revision"
    for stem in (
        "discovery",
        "github_discovery",
        "repository",
        "repository_retrieval",
        "workflow",
        "invocation",
        "temporal",
        "local_git",
        "dependency_history",
        "advisory",
        "evidence_ledger",
    ):
        assert (module_dir / f"{stem}.py").is_file()
