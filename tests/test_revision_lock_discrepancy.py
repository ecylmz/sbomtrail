from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path

import polars as pl
import pyarrow.parquet as pq
import pytest

from sbomtrail.revision import lock_discrepancy as ld
from sbomtrail.revision.human_benchmark_replay import (
    CaseMappingStatus,
    MappedBenchmarkCase,
    replay_benchmark_case,
    write_replay_rows,
)

PROXY = date(2024, 6, 1)  # pre-boundary is 2023-06-01
EARLY = "2022-01-01"
LATE = "2024-03-01"


def _epoch(day: str) -> int:
    return int(datetime.fromisoformat(day).replace(tzinfo=UTC).timestamp())


def _build_repo(path: Path, commits: list[tuple[str, dict[str, str | None]]]) -> str:
    """Create a bare repository with exact commit dates through git fast-import."""
    subprocess.run(["git", "init", "--bare", "--quiet", "-b", "main", str(path)], check=True)
    stream = bytearray()
    for index, (day, files) in enumerate(commits):
        message = f"commit {index}".encode()
        stream += b"commit refs/heads/main\n"
        stream += f"committer T <t@example.invalid> {_epoch(day)} +0000\n".encode()
        stream += f"data {len(message)}\n".encode() + message + b"\n"
        for name, content in files.items():
            if content is None:
                stream += f"D {name}\n".encode()
            else:
                body = content.encode()
                stream += f"M 100644 inline {name}\n".encode()
                stream += f"data {len(body)}\n".encode() + body + b"\n"
        stream += b"\n"
    subprocess.run(
        ["git", "-C", str(path), "fast-import", "--quiet"], input=bytes(stream), check=True
    )
    completed = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "refs/heads/main"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _pair(
    repository: str,
    ecosystem: str = "npm",
    *,
    bounded: bool = False,
    recorded: tuple[str, ...] = (),
    created: date | None = date(2015, 1, 1),
    plausible: bool = True,
    sources: tuple[str, ...] = ("github-code-search",),
    proxy: date = PROXY,
) -> ld.SignalPair:
    return ld.SignalPair(
        pair_id=ld.stable_pair_id(repository, ecosystem),
        repository=repository,
        ecosystem=ecosystem,
        proxy_date=proxy,
        created_date=created,
        plausible_pre_post=plausible,
        bounded_positive=bounded,
        bounded_earliest_lock_date=None,
        recorded_lock_paths=recorded,
        source_ids=sources,
        attrition_auditable=True,
    )


def _index(*mirrors: tuple[str, Path, str]) -> ld.MirrorIndex:
    index = ld.MirrorIndex()
    for repository, path, tip in mirrors:
        index.mirrors[repository.lower()] = ld.MirrorHandle(
            path, ld.MirrorSource.FORENSIC_MIRROR, tip, "test"
        )
    return index


def _by_repository(results: list[ld.PairResult]) -> dict[str, ld.PairResult]:
    return {f"{r.canonical_repository}|{r.ecosystem}": r for r in results}


def test_every_outcome_and_mechanism_on_synthetic_repositories(tmp_path: Path) -> None:
    root = tmp_path
    mirrors: list[tuple[str, Path, str]] = []

    def add(name: str, commits: list[tuple[str, dict[str, str | None]]]) -> None:
        path = tmp_path / f"{name.replace('/', '__')}.git"
        mirrors.append((name, path, _build_repo(path, commits)))

    root_files: dict[str, str | None] = {"package.json": "{}", "package-lock.json": "{}"}
    add("o/agree-pos", [(EARLY, root_files)])
    add("o/agree-neg", [(EARLY, {"package.json": "{}"})])
    add("o/late-lock", [(EARLY, {"package.json": "{}"}), (LATE, {"package-lock.json": "{}"})])
    add("o/root", [(EARLY, root_files)])
    add(
        "o/nested",
        [
            (
                EARLY,
                {"packages/app/package.json": "{}", "packages/app/package-lock.json": "{}"},
            )
        ],
    )
    add(
        "o/mixed",
        [
            (
                EARLY,
                {
                    "package.json": "{}",
                    "package-lock.json": "{}",
                    "packages/app/package.json": "{}",
                    "packages/app/package-lock.json": "{}",
                },
            )
        ],
    )
    many: list[tuple[str, dict[str, str | None]]] = [(EARLY, root_files)]
    for number in range(1, 102):
        many.append(
            (
                f"2022-{(number // 28) + 2:02d}-{(number % 28) + 1:02d}",
                {"package-lock.json": f'{{"n": {number}}}'},
            )
        )
    add("o/capped", many)
    add("o/other", [(EARLY, root_files), ("2022-02-01", {"package-lock.json": '{"a": 1}'})])
    add("o/pypi", [(EARLY, {"pyproject.toml": "", "Pipfile.lock": "{}"})])

    pairs = [
        _pair("o/agree-pos", bounded=True, recorded=("package-lock.json",)),
        _pair("o/agree-neg"),
        _pair("o/late-lock", bounded=True, recorded=("package-lock.json",)),
        _pair("o/root"),
        _pair("o/nested"),
        _pair("o/mixed"),
        _pair("o/capped", recorded=("package-lock.json",)),
        _pair("o/other", recorded=("package-lock.json",)),
        _pair("o/pypi", "PyPI"),
        _pair("o/gone"),
        _pair("o/big"),
        _pair("o/never"),
        _pair("o/java", "Maven"),
    ]
    index = _index(*mirrors)
    for repository, state in (("o/gone", "UNREACHABLE"), ("o/big", "RESOURCE_BOUND")):
        index.failures[repository.lower()] = ld.AcquisitionRecord(
            repository, "u", state, state, None, None, None, "t", "t", None, 0.0, 1, "git"
        )
    results = _by_repository(ld.evaluate_pairs(pairs, index, root))

    outcome = {key: value.outcome for key, value in results.items()}
    assert outcome["o/agree-pos|npm"] == "AGREE"
    assert outcome["o/agree-neg|npm"] == "AGREE"
    assert outcome["o/late-lock|npm"] == "BOUNDED_POSITIVE_REPLAY_NEGATIVE"
    for name in ("root", "nested", "mixed", "capped", "other"):
        assert outcome[f"o/{name}|npm"] == "BOUNDED_NEGATIVE_REPLAY_POSITIVE"
    assert outcome["o/pypi|PyPI"] == "BOUNDED_NEGATIVE_REPLAY_POSITIVE"
    assert results["o/pypi|PyPI"].mechanism == "root_or_mixed"
    assert results["o/pypi|PyPI"].replay_dependency_family == "pipenv_lock"

    mechanism = {
        name: results[f"o/{name}|npm"].mechanism
        for name in ("root", "nested", "mixed", "capped", "other")
    }
    assert mechanism == {
        "root": "root_or_mixed",
        "nested": "nested_only",
        "mixed": "root_or_mixed",
        "capped": "history_cap",
        "other": "other",
    }
    assert results["o/capped|npm"].mechanism_max_path_commit_count == 102
    assert results["o/other|npm"].mechanism_max_path_commit_count == 2
    assert results["o/agree-pos|npm"].mechanism is None

    assert outcome["o/gone|npm"] == "REPLAY_INDETERMINATE"
    assert results["o/gone|npm"].replay_reason_code == "REPO_UNREACHABLE"
    assert results["o/big|npm"].replay_reason_code == "RESOURCE_BOUND"
    assert results["o/never|npm"].replay_reason_code == "NOT_ACQUIRED"
    assert results["o/never|npm"].replay_classification == "INDETERMINATE"

    maven = results["o/java|Maven"]
    assert maven.outcome == "NOT_COMPARABLE"
    assert maven.replay_classification == "NOT_RUN"
    assert maven.replay_reason_code == "MAVEN_NO_RESOLVED_LOCK_FAMILY"


def test_unresolvable_tip_is_indeterminate_never_negative(tmp_path: Path) -> None:
    path = tmp_path / "r.git"
    _build_repo(path, [(EARLY, {"package.json": "{}"})])
    index = _index(("o/r", path, "0" * 40))
    result = ld.evaluate_pairs([_pair("o/r")], index, tmp_path)[0]
    assert result.outcome == "REPLAY_INDETERMINATE"
    assert result.replay_classification == "INDETERMINATE"
    assert result.history_complete is False


def test_replay_matches_frozen_benchmark_replay_on_synthetic_mirror(tmp_path: Path) -> None:
    path = tmp_path / "r.git"
    tip = _build_repo(path, [(EARLY, {"package.json": "{}", "package-lock.json": "{}"})])
    case = MappedBenchmarkCase(
        "c1", "o/r", "npm", PROXY, CaseMappingStatus.READY, None, None, path, tip, "x"
    )
    frozen = replay_benchmark_case(case, 12)
    observed = ld.replay_repository(path, tip, [("npm", PROXY)])[0]
    assert (observed.classification, observed.reason_code) == (
        frozen.classification,
        frozen.reason_code,
    )
    assert (observed.pre_boundary, observed.pre_commit) == (frozen.pre_boundary, frozen.pre_commit)
    assert observed.evidence_paths == ("package-lock.json",)


def test_parity_gate_passes_and_fails_on_a_changed_measurement(tmp_path: Path) -> None:
    path = tmp_path / "o__r.git"
    tip = _build_repo(path, [(EARLY, {"package.json": "{}", "package-lock.json": "{}"})])
    case = MappedBenchmarkCase(
        "c1", "o/r", "npm", PROXY, CaseMappingStatus.READY, None, None, path, tip, "x"
    )
    frozen_path = tmp_path / "frozen.parquet"
    write_replay_rows((replay_benchmark_case(case, 12),), frozen_path)
    index = _index(("o/r", path, tip))
    passed = ld.run_parity_gate([_pair("o/r")], index, frozen_path, expected_rows=1)
    assert passed.status == "PASS"
    assert passed.exact_rows == 1

    shifted = [_pair("o/r", proxy=date(2023, 1, 1))]
    failed = ld.run_parity_gate(shifted, index, frozen_path, expected_rows=1)
    assert failed.status == "FAIL"
    assert "introduction_proxy_date" in failed.rows[0].differences
    assert ld.run_parity_gate([_pair("o/r")], index, frozen_path, expected_rows=2).status == "FAIL"


def test_mechanism_rule_and_cap_boundary() -> None:
    def counter(value: int) -> object:
        return lambda path: value

    mechanism = ld.classify_mechanism
    assert mechanism(["package-lock.json"], [], counter(0)) == (ld.Mechanism.ROOT_OR_MIXED, None)
    assert mechanism(["a/package-lock.json"], [], counter(0)) == (ld.Mechanism.NESTED_ONLY, None)
    assert mechanism(["a/x.lock", "x.lock"], ["z"], counter(0))[0] == ld.Mechanism.ROOT_OR_MIXED
    assert mechanism(["x.lock"], ["x.lock"], counter(100)) == (ld.Mechanism.OTHER, 100)
    assert mechanism(["x.lock"], ["x.lock"], counter(101)) == (ld.Mechanism.HISTORY_CAP, 101)
    assert mechanism([], [], counter(0)) == (ld.Mechanism.OTHER, None)


@pytest.mark.parametrize(
    ("bounded", "ecosystem", "replay", "expected"),
    [
        (True, "npm", "POSITIVE", "AGREE"),
        (False, "PyPI", "NEGATIVE", "AGREE"),
        (False, "npm", "POSITIVE", "BOUNDED_NEGATIVE_REPLAY_POSITIVE"),
        (True, "npm", "NEGATIVE", "BOUNDED_POSITIVE_REPLAY_NEGATIVE"),
        (True, "npm", "INDETERMINATE", "REPLAY_INDETERMINATE"),
        (False, "npm", None, "REPLAY_INDETERMINATE"),
        (False, "Maven", "NEGATIVE", "NOT_COMPARABLE"),
        (True, "Maven", None, "NOT_COMPARABLE"),
    ],
)
def test_outcome_table(bounded: bool, ecosystem: str, replay: str | None, expected: str) -> None:
    result = ld.classify_outcome(
        bounded_positive=bounded, ecosystem=ecosystem, replay_classification=replay
    )
    assert result.value == expected


def test_window_strata() -> None:
    assert ld.window_stratum(_pair("o/a")) is ld.WindowStratum.TWELVE_MONTH
    assert ld.window_stratum(_pair("o/a", plausible=False)) is ld.WindowStratum.OTHER
    recent = _pair("o/a", created=date(2023, 8, 1))
    assert ld.window_stratum(recent) is ld.WindowStratum.STRUCTURALLY_NEGATIVE
    after_proxy = _pair("o/a", created=date(2025, 1, 1), plausible=False)
    assert ld.window_stratum(after_proxy) is ld.WindowStratum.STRUCTURALLY_NEGATIVE
    edge = _pair("o/a", created=date(2023, 6, 3))
    assert ld.window_stratum(edge) is ld.WindowStratum.STRUCTURALLY_NEGATIVE
    assert (
        ld.window_stratum(_pair("o/a", created=date(2023, 6, 2))) is ld.WindowStratum.TWELVE_MONTH
    )


def _result(
    outcome: str, repository: str, ecosystem: str = "npm", stratum: str = "twelve_month"
) -> ld.PairResult:
    pair = _pair(repository, ecosystem)
    replay = ld.PairReplay("NEGATIVE", "r", PROXY, None, None, (), None, True, True, 1)
    row = ld._skeleton(pair, replay, None, Path("."))
    row["outcome"] = outcome
    row["window_stratum"] = stratum
    return ld.PairResult(**row)


def test_summary_headline_excludes_structural_and_maven_and_is_deterministic() -> None:
    results = (
        [_result("AGREE", f"o/a{i}") for i in range(6)]
        + [_result("BOUNDED_NEGATIVE_REPLAY_POSITIVE", f"o/d{i}") for i in range(2)]
        + [_result("BOUNDED_POSITIVE_REPLAY_NEGATIVE", "o/e")]
        + [_result("REPLAY_INDETERMINATE", "o/i", stratum="other")]
        + [_result("AGREE", f"o/s{i}", stratum="structurally_negative") for i in range(5)]
        + [_result("NOT_COMPARABLE", "o/m", "Maven")]
    )
    first = ld.build_summary(results)
    second = ld.build_summary(results)
    assert first == second
    headline = first[0]
    assert headline["scope"] == "headline"
    assert headline["n_pairs"] == 10
    assert headline["n_determinate"] == 9
    assert headline["n_disagree"] == 3
    assert headline["disagreement_rate"] == pytest.approx(3 / 9)
    assert 0 <= headline["wilson_low"] < 3 / 9 < headline["wilson_high"] <= 1
    assert 0 <= headline["bootstrap_low"] <= headline["bootstrap_high"] <= 1
    assert headline["bound_low_indeterminate_agree"] == pytest.approx(3 / 10)
    assert headline["bound_high_indeterminate_disagree"] == pytest.approx(4 / 10)
    structural = next(
        row
        for row in first
        if row["scope"] == "stratum" and row["window_stratum"] == "structurally_negative"
    )
    assert structural["n_pairs"] == 5
    assert structural["disagreement_rate"] == 0


def test_bootstrap_is_seeded_and_clustered() -> None:
    clusters = {"a": (4, 4), "b": (4, 0), "c": (4, 0), "d": (4, 0)}
    first = ld.cluster_bootstrap_interval(clusters)
    assert first == ld.cluster_bootstrap_interval(clusters)
    assert first is not None
    low, high, valid = first
    assert valid == ld.BOOTSTRAP_REPLICATES
    assert low == 0.0
    assert high > 0.25  # whole-repository resampling is wider than pair-level binomial
    assert ld.cluster_bootstrap_interval({}) is None
    assert ld.cluster_bootstrap_interval({"a": (0, 0)}) is None


def test_load_pairs_and_reconciliation(tmp_path: Path) -> None:
    def audit_row(
        repo: str, eco: str, proxy: str | None, archived: bool = False
    ) -> dict[str, object]:
        return {
            "canonical_repository": repo,
            "ecosystem": eco,
            "github_status": "available",
            "is_fork": False,
            "is_archived": archived,
            "tree_truncated": False,
            "generation_workflows": [".github/workflows/x.yml"],
            "introduction_proxy_date": proxy,
            "created_at": "2015-01-01",
            "plausible_pre_post": True,
            "historical_resolved_lock_available": False,
            "earliest_lock_history_date": None,
            "resolved_lock_paths": [],
            "source_ids": ["github-code-search"],
        }

    rows = [
        audit_row("o/a", "npm", "2024-01-01"),
        audit_row("o/b", "PyPI", "2024-01-01", archived=True),
        audit_row("o/c", "npm", None),
        audit_row("o/d", "none_detected", "2024-01-01"),
    ]
    audit = tmp_path / "audit.parquet"
    pl.DataFrame(rows).write_parquet(audit)
    framework = tmp_path / "framework.parquet"
    pl.DataFrame(
        {
            "canonical_repository": ["o/a", "o/b", "o/c"],
            "ecosystems": [["npm"], ["PyPI"], ["npm"]],
            "generation_workflows": [["w"], ["w"], ["w"]],
            "introduction_proxy_date_min": ["2024-01-01", "2024-01-01", None],
        }
    ).write_parquet(framework)
    attrition = tmp_path / "attrition.parquet"
    pl.DataFrame({"stage": ["generation_workflow_signal"], "count": [2]}).write_parquet(attrition)

    pairs = ld.load_signal_pairs(audit)
    assert [(p.repository, p.ecosystem) for p in pairs] == [("o/a", "npm"), ("o/b", "PyPI")]
    assert [p.attrition_auditable for p in pairs] == [True, False]
    reconciliation = ld.reconcile_pair_universe(audit, framework, attrition)
    assert reconciliation.audit_signal_pairs == 3
    assert reconciliation.audit_pairs_with_proxy == 2
    assert reconciliation.framework_matches_audit
    assert reconciliation.attrition_generation_signal_total == 2
    assert reconciliation.pairs_excluded_from_attrition == ("o/b|PyPI",)
    assert reconciliation.gap_pairs_total_vs_attrition == 1
    assert reconciliation.gap_explained_by_auditable_filter is True


def test_parse_ls_remote_and_public_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    sha = "a" * 40
    assert ld.parse_ls_remote_head(f"ref: refs/heads/trunk\tHEAD\n{sha}\tHEAD\n") == (
        "refs/heads/trunk",
        sha,
    )
    assert ld.parse_ls_remote_head("") == (None, None)
    monkeypatch.setenv("GH_TOKEN", "secret")
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("GIT_ASKPASS", "/bin/helper")
    environment = ld.public_git_environment()
    assert "GH_TOKEN" not in environment
    assert "GITHUB_TOKEN" not in environment
    assert environment["GIT_ASKPASS"] == ""
    assert environment["GIT_TERMINAL_PROMPT"] == "0"
    assert environment["GIT_CONFIG_GLOBAL"] == os.devnull


def _remote(tmp_path: Path, repository: str) -> str:
    remotes = tmp_path / "remotes"
    path = remotes / f"{repository}.git"
    path.parent.mkdir(parents=True, exist_ok=True)
    tip = _build_repo(path, [(EARLY, {"package.json": "{}", "package-lock.json": "{}"})])
    for key, value in (
        ("uploadpack.allowFilter", "true"),
        ("uploadpack.allowAnySHA1InWant", "true"),
    ):
        subprocess.run(["git", "-C", str(path), "config", key, value], check=True)
    return tip


def test_acquisition_states_resume_and_index(tmp_path: Path) -> None:
    tip = _remote(tmp_path, "o/ok")
    template = f"file://{tmp_path}/remotes/{{repository}}.git"
    clone_root = tmp_path / "clones"
    options = {"remote_url_template": template, "poll_seconds": 0.01}

    record = ld.acquire_repository("o/ok", clone_root, **options)
    assert record.state == "COMPLETE"
    assert record.tip_sha == tip
    assert record.default_ref == "refs/heads/main"
    assert record.ls_remote_at is not None
    assert (clone_root / "repositories" / "o__ok.git").is_dir()
    assert not (clone_root / "repositories" / "o__ok.git.partial").exists()

    again = ld.acquire_pending(["o/ok"], clone_root, **options)[0]
    assert again.started_at == record.started_at  # terminal record is kept, not refetched

    missing = ld.acquire_repository("o/missing", clone_root, **options)
    assert missing.state == "UNREACHABLE"
    assert missing.reason_code == "REPO_UNREACHABLE"

    _remote(tmp_path, "o/big")
    bound = ld.acquire_repository("o/big", clone_root, size_limit_bytes=1, **options)
    assert bound.state == "RESOURCE_BOUND"
    assert bound.reason_code == "RESOURCE_BOUND"
    assert not (clone_root / "repositories" / "o__big.git").exists()
    assert not (clone_root / "repositories" / "o__big.git.partial").exists()

    _remote(tmp_path, "o/slow")
    slow = ld.acquire_repository("o/slow", clone_root, timeout_seconds=0, **options)
    assert slow.state == "TIMEOUT"
    retried = ld.acquire_pending(["o/slow"], clone_root, **options)[0]
    assert retried.state == "COMPLETE"
    assert retried.attempts == 2

    index = ld.build_mirror_index(
        tmp_path,
        forensic_evidence_directory=tmp_path / "none",
        revision_snapshot=tmp_path / "none.parquet",
        revision_cache_root=tmp_path / "none",
        clone_root=clone_root,
    )
    handle = index.lookup("o/ok")
    assert handle is not None
    assert handle.source is ld.MirrorSource.NEW_CLONE
    assert handle.tip_source == "ls_remote_symref_head"
    assert index.failure("o/missing") is not None
    assert index.failure("o/big") is not None
    results = ld.evaluate_pairs(
        [_pair("o/ok"), _pair("o/missing"), _pair("o/big")], index, tmp_path
    )
    by_name = {r.canonical_repository: r for r in results}
    assert by_name["o/ok"].outcome == "BOUNDED_NEGATIVE_REPLAY_POSITIVE"
    assert by_name["o/ok"].mirror_source == "new_clone"
    assert by_name["o/missing"].replay_reason_code == "REPO_UNREACHABLE"
    assert by_name["o/big"].replay_reason_code == "RESOURCE_BOUND"
    assert by_name["o/big"].outcome == "REPLAY_INDETERMINATE"


def test_forensic_and_revision_mirror_priority(tmp_path: Path) -> None:
    (tmp_path / "mirror.git").mkdir()
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "c1.json").write_text(
        json.dumps(
            {
                "canonical_repository": "O/R",
                "direct_git": {"mirror_path": "mirror.git", "default_tip_commit": "b" * 40},
            }
        )
    )
    handles = ld.load_forensic_mirrors(tmp_path, evidence)
    assert handles["o/r"].tip_sha == "b" * 40
    assert handles["o/r"].source is ld.MirrorSource.FORENSIC_MIRROR


def test_outputs_roundtrip_and_schema(tmp_path: Path) -> None:
    results = [_result("AGREE", "o/a"), _result("NOT_COMPARABLE", "o/m", "Maven")]
    digest = ld.write_pair_table(results, tmp_path / "pairs.parquet")
    table = pq.read_table(tmp_path / "pairs.parquet")
    assert table.schema.equals(ld.PAIR_SCHEMA)
    assert table.num_rows == 2
    assert len(digest) == 64
    summary = ld.build_summary(results)
    ld.write_csv(summary, ld.SUMMARY_COLUMNS, tmp_path / "summary.csv")
    header = (tmp_path / "summary.csv").read_text().splitlines()[0]
    assert header == ",".join(ld.SUMMARY_COLUMNS)
    payload = ld.schema_payload()
    names = {item["name"] for item in payload["tables"]["lock_discrepancy_pairs.parquet"]}
    assert names == set(ld.PAIR_SCHEMA.names)
    assert all(item["description"] for item in payload["tables"]["lock_discrepancy_pairs.parquet"])


def test_partial_clone_needs_lazy_fetch_only_for_new_clones(tmp_path: Path) -> None:
    body = "line\n" * 200
    remotes = tmp_path / "remotes" / "o"
    remotes.mkdir(parents=True)
    path = remotes / "ren.git"
    tip = _build_repo(
        path,
        [
            (EARLY, {"package.json": body, "package-lock.json": "{}"}),
            ("2022-02-01", {"package.json": None, "apps/x/package.json": body + "extra\n"}),
        ],
    )
    for key, value in (
        ("uploadpack.allowFilter", "true"),
        ("uploadpack.allowAnySHA1InWant", "true"),
    ):
        subprocess.run(["git", "-C", str(path), "config", key, value], check=True)
    clone_root = tmp_path / "clones"
    record = ld.acquire_repository(
        "o/ren",
        clone_root,
        remote_url_template=f"file://{tmp_path}/remotes/{{repository}}.git",
        poll_seconds=0.01,
    )
    assert record.state == "COMPLETE"
    assert record.tip_sha == tip
    clone = clone_root / "repositories" / "o__ren.git"

    index = ld.MirrorIndex()
    index.mirrors["o/ren"] = ld.MirrorHandle(clone, ld.MirrorSource.REVISION_V1_MIRROR, tip, "test")
    assert ld.probe_read_only_mirrors([_pair("o/ren")], index) == ["o/ren"]
    read_only = ld.replay_repository(clone, tip, [("npm", PROXY)])[0]
    assert read_only.classification == "INDETERMINATE"
    assert read_only.reason_code == "incomplete_default_history_or_tree_enumeration"
    lazy = ld.replay_repository(clone, tip, [("npm", PROXY)], allow_lazy_fetch=True)[0]
    assert lazy.classification == "POSITIVE"
    assert "GIT_NO_LAZY_FETCH" not in os.environ
    assert ld.probe_read_only_mirrors([_pair("o/ren")], index) == []
