"""Label-free bounded-versus-complete lock-path discrepancy (AMENDMENT-017, ARD-051).

The module compares two measurement procedures for historical lock-path
evidence on generation-workflow signal pairs that have an introduction proxy:

* the recorded ORIGINAL bounded classification
  (``historical_resolved_lock_available`` in the frozen Phase 2 candidate audit,
  rule: earliest lock-path commit <= proxy - 365 days), and
* the frozen complete-history replay (mode ``BENCHMARK_PRE_WINDOW``, frozen path
  families, project relevance and pre-window rule, all reused unchanged from
  :mod:`sbomtrail.revision.human_benchmark_replay`).

The result is a discrepancy rate between two procedures. It is not accuracy, not
prevalence, not feasibility, and not an outcome. No advisory, remediation,
treatment, matching, or causal quantity is read.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import shutil
import signal
import subprocess
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any

import polars as pl
import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.dependency_history import (
    DependencyEvidenceMode,
    assess_dependency_evidence,
    scan_project_history_dag_compatibility,
)
from sbomtrail.revision.human_benchmark_replay import FROZEN_BENCHMARK_PATH_SPECS
from sbomtrail.revision.local_git import (
    FirstParentHistory,
    GitCommandError,
    scan_default_tip_ancestry,
)
from sbomtrail.revision.temporal import EvidenceClassification, shift_utc_calendar_months
from sbomtrail.stats import wilson_interval

LOGGER = logging.getLogger(__name__)

ECOSYSTEMS = ("npm", "Maven", "PyPI")
WINDOW_MONTHS = 12
BOUNDED_WINDOW_DAYS = 365
HISTORY_CAP_COMMITS = 100
BOOTSTRAP_SEED = 2026100301
BOOTSTRAP_REPLICATES = 2000
RESOURCE_BOUND_BYTES = 3 * 1024**3
PUBLIC_URL_TEMPLATE = "https://github.com/{repository}.git"
SCHEMA_VERSION = 1
EXPECTED_PAIR_COUNT = 286


class DiscrepancyOutcome(StrEnum):
    AGREE = "AGREE"
    BOUNDED_NEGATIVE_REPLAY_POSITIVE = "BOUNDED_NEGATIVE_REPLAY_POSITIVE"
    BOUNDED_POSITIVE_REPLAY_NEGATIVE = "BOUNDED_POSITIVE_REPLAY_NEGATIVE"
    REPLAY_INDETERMINATE = "REPLAY_INDETERMINATE"
    NOT_COMPARABLE = "NOT_COMPARABLE"


DISAGREEMENTS = frozenset(
    {
        DiscrepancyOutcome.BOUNDED_NEGATIVE_REPLAY_POSITIVE,
        DiscrepancyOutcome.BOUNDED_POSITIVE_REPLAY_NEGATIVE,
    }
)


class Mechanism(StrEnum):
    ROOT_OR_MIXED = "root_or_mixed"
    NESTED_ONLY = "nested_only"
    HISTORY_CAP = "history_cap"
    OTHER = "other"


class WindowStratum(StrEnum):
    TWELVE_MONTH = "twelve_month"
    OTHER = "other"
    STRUCTURALLY_NEGATIVE = "structurally_negative"


class MirrorSource(StrEnum):
    FORENSIC_MIRROR = "existing_forensic_mirror"
    REVISION_V1_MIRROR = "existing_revision_v1_mirror"
    NEW_CLONE = "new_clone"
    NONE = "none"


class AcquisitionState(StrEnum):
    COMPLETE = "COMPLETE"
    UNREACHABLE = "UNREACHABLE"
    RESOURCE_BOUND = "RESOURCE_BOUND"
    TIMEOUT = "TIMEOUT"
    FAILED = "FAILED"


TERMINAL_ACQUISITION_STATES = frozenset(
    {
        AcquisitionState.COMPLETE,
        AcquisitionState.UNREACHABLE,
        AcquisitionState.RESOURCE_BOUND,
    }
)

ACQUISITION_REASON_CODES = {
    AcquisitionState.UNREACHABLE.value: "REPO_UNREACHABLE",
    AcquisitionState.RESOURCE_BOUND.value: "RESOURCE_BOUND",
    AcquisitionState.TIMEOUT.value: "ACQUISITION_TIMEOUT",
    AcquisitionState.FAILED.value: "ACQUISITION_FAILED",
}


class DiscrepancyContractError(ValueError):
    """Raised when an input or invariant of the frozen contract is violated."""


# ---------------------------------------------------------------------------
# Pair universe
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignalPair:
    """One generation-workflow signal repository-ecosystem pair with a proxy."""

    pair_id: str
    repository: str
    ecosystem: str
    proxy_date: date
    created_date: date | None
    plausible_pre_post: bool
    bounded_positive: bool
    bounded_earliest_lock_date: date | None
    recorded_lock_paths: tuple[str, ...]
    source_ids: tuple[str, ...]
    attrition_auditable: bool

    @property
    def bounded_history_method(self) -> str:
        """Which bounded history call produced the recorded earliest-lock date."""
        if "github-code-search" in self.source_ids:
            return "graphql_history_first_100"
        return "rest_commits_last_page"


def stable_pair_id(repository: str, ecosystem: str) -> str:
    digest = hashlib.sha256(f"{repository}|{ecosystem}|lock-discrepancy-v1".encode()).hexdigest()
    return f"ld_{digest[:16]}"


def _iso_date(value: object) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value)
    return date.fromisoformat(text[:10]) if text else None


def window_stratum(pair: SignalPair) -> WindowStratum:
    """Assign the window stratum; structural negativity takes precedence.

    A repository created later than ``proxy - 365 days`` (including after the
    proxy itself) cannot normally hold a lock path twelve months before the
    proxy under either procedure. Pairs with the recorded plausible twelve-month
    pre/post flag are ``twelve_month``. Everything else is ``other``.
    """
    if pair.created_date is not None and pair.created_date > pair.proxy_date - timedelta(
        days=BOUNDED_WINDOW_DAYS
    ):
        return WindowStratum.STRUCTURALLY_NEGATIVE
    return WindowStratum.TWELVE_MONTH if pair.plausible_pre_post else WindowStratum.OTHER


def bounded_rule_recomputed(pair: SignalPair) -> bool:
    """Date-level recomputation of the bounded rule, used only as a consistency check."""
    return bool(
        pair.bounded_earliest_lock_date is not None
        and pair.bounded_earliest_lock_date <= pair.proxy_date - timedelta(days=BOUNDED_WINDOW_DAYS)
    )


def _auditable(row: Mapping[str, Any]) -> bool:
    return bool(
        row["github_status"] == "available"
        and row["is_fork"] is False
        and row["is_archived"] is False
        and row["tree_truncated"] is False
    )


def _signal_rows(audit_path: Path) -> list[dict[str, Any]]:
    frame = pl.read_parquet(audit_path)
    selected = frame.filter(
        pl.col("ecosystem").is_in(ECOSYSTEMS) & (pl.col("generation_workflows").list.len() > 0)
    )
    return list(selected.sort(["canonical_repository", "ecosystem"]).iter_rows(named=True))


def load_signal_pairs(audit_path: Path) -> tuple[SignalPair, ...]:
    """Load every signal pair that has an introduction proxy from the frozen audit."""
    pairs: list[SignalPair] = []
    for row in _signal_rows(audit_path):
        proxy = _iso_date(row["introduction_proxy_date"])
        if proxy is None:
            continue
        repository = str(row["canonical_repository"])
        ecosystem = str(row["ecosystem"])
        pairs.append(
            SignalPair(
                pair_id=stable_pair_id(repository, ecosystem),
                repository=repository,
                ecosystem=ecosystem,
                proxy_date=proxy,
                created_date=_iso_date(row["created_at"]),
                plausible_pre_post=bool(row["plausible_pre_post"]),
                bounded_positive=bool(row["historical_resolved_lock_available"]),
                bounded_earliest_lock_date=_iso_date(row["earliest_lock_history_date"]),
                recorded_lock_paths=tuple(sorted(str(p) for p in row["resolved_lock_paths"])),
                source_ids=tuple(sorted(str(s) for s in row["source_ids"])),
                attrition_auditable=_auditable(row),
            )
        )
    identifiers = Counter(pair.pair_id for pair in pairs)
    duplicates = [key for key, count in identifiers.items() if count > 1]
    if duplicates:
        raise DiscrepancyContractError(f"duplicate pair identifiers: {duplicates}")
    return tuple(pairs)


@dataclass(frozen=True)
class PairReconciliation:
    audit_signal_pairs: int
    audit_pairs_with_proxy: int
    audit_pairs_without_proxy: tuple[str, ...]
    framework_signal_pairs: int
    framework_pairs_with_proxy: int
    framework_matches_audit: bool
    attrition_generation_signal_total: int | None
    attrition_auditable_pairs_all: int
    pairs_excluded_from_attrition: tuple[str, ...]
    gap_pairs_total_vs_attrition: int | None
    gap_explained_by_auditable_filter: bool | None


def reconcile_pair_universe(
    audit_path: Path,
    framework_path: Path,
    attrition_path: Path | None,
) -> PairReconciliation:
    """Explain the framework (289) versus publication attrition (287) pair counts."""
    rows = _signal_rows(audit_path)
    audit_all = {(str(r["canonical_repository"]), str(r["ecosystem"])) for r in rows}
    audit_proxy = {
        (str(r["canonical_repository"]), str(r["ecosystem"]))
        for r in rows
        if r["introduction_proxy_date"] is not None
    }
    framework = pl.read_parquet(framework_path).filter(
        pl.col("generation_workflows").list.len() > 0
    )
    framework_pairs: set[tuple[str, str]] = set()
    framework_proxy: set[tuple[str, str]] = set()
    for row in framework.iter_rows(named=True):
        for ecosystem in row["ecosystems"]:
            if ecosystem in ECOSYSTEMS:
                key = (str(row["canonical_repository"]), str(ecosystem))
                framework_pairs.add(key)
                if row["introduction_proxy_date_min"] is not None:
                    framework_proxy.add(key)
    excluded = tuple(
        sorted(f"{r['canonical_repository']}|{r['ecosystem']}" for r in rows if not _auditable(r))
    )
    auditable = sum(1 for r in rows if _auditable(r))
    attrition_total: int | None = None
    if attrition_path is not None and attrition_path.is_file():
        attrition = pl.read_parquet(attrition_path).filter(
            pl.col("stage") == "generation_workflow_signal"
        )
        attrition_total = int(attrition["count"].sum())
    gap = len(framework_pairs) - attrition_total if attrition_total is not None else None
    return PairReconciliation(
        audit_signal_pairs=len(audit_all),
        audit_pairs_with_proxy=len(audit_proxy),
        audit_pairs_without_proxy=tuple(
            sorted(f"{repo}|{eco}" for repo, eco in audit_all - audit_proxy)
        ),
        framework_signal_pairs=len(framework_pairs),
        framework_pairs_with_proxy=len(framework_proxy),
        framework_matches_audit=framework_pairs == audit_all and framework_proxy == audit_proxy,
        attrition_generation_signal_total=attrition_total,
        attrition_auditable_pairs_all=auditable,
        pairs_excluded_from_attrition=excluded,
        gap_pairs_total_vs_attrition=gap,
        gap_explained_by_auditable_filter=(
            None if gap is None else (auditable == attrition_total and gap == len(excluded))
        ),
    )


# ---------------------------------------------------------------------------
# Mirrors and acquisition
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MirrorHandle:
    path: Path
    source: MirrorSource
    tip_sha: str
    tip_source: str
    acquired_at: str | None = None
    default_ref: str | None = None


@dataclass(frozen=True)
class AcquisitionRecord:
    repository: str
    remote_url: str
    state: str
    reason_code: str
    default_ref: str | None
    tip_sha: str | None
    ls_remote_at: str | None
    started_at: str
    completed_at: str
    size_bytes: int | None
    duration_seconds: float
    attempts: int
    git_version: str
    error: str | None = None

    def payload(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, **asdict(self)}


def repository_key(repository: str) -> str:
    """Filesystem-safe key for one canonical ``owner/name`` repository."""
    owner, _, name = repository.lower().partition("/")
    if not owner or not name or "/" in name or ".." in repository:
        raise DiscrepancyContractError(f"invalid repository identity: {repository}")
    return f"{owner}__{name}"


@dataclass
class MirrorIndex:
    """Resolve each repository to a usable mirror or to a recorded failure."""

    mirrors: dict[str, MirrorHandle] = field(default_factory=dict)
    failures: dict[str, AcquisitionRecord] = field(default_factory=dict)

    def lookup(self, repository: str) -> MirrorHandle | None:
        return self.mirrors.get(repository.lower())

    def failure(self, repository: str) -> AcquisitionRecord | None:
        return self.failures.get(repository.lower())


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def load_forensic_mirrors(root: Path, evidence_directory: Path) -> dict[str, MirrorHandle]:
    """Read-only index of the full forensic mirrors with their recorded pinned tips."""
    handles: dict[str, MirrorHandle] = {}
    if not evidence_directory.is_dir():
        return handles
    for record_path in sorted(evidence_directory.glob("*.json")):
        record = json.loads(record_path.read_text(encoding="utf-8"))
        direct = record.get("direct_git")
        if not isinstance(direct, dict) or not direct.get("mirror_path"):
            continue
        tip = direct.get("default_tip_commit")
        if not tip:
            continue
        mirror = (root / str(direct["mirror_path"])).resolve()
        if not mirror.is_dir() or not _inside(root, mirror):
            continue
        key = str(record["canonical_repository"]).lower()
        handle = MirrorHandle(
            mirror,
            MirrorSource.FORENSIC_MIRROR,
            str(tip),
            "recorded_forensic_evidence",
            None,
            direct.get("default_ref"),
        )
        previous = handles.get(key)
        if previous is not None and (previous.path, previous.tip_sha) != (mirror, str(tip)):
            raise DiscrepancyContractError(f"conflicting forensic mirror records for {key}")
        handles[key] = handle
    return handles


def load_revision_v1_mirrors(
    root: Path,
    snapshot_path: Path,
    cache_root: Path,
) -> dict[str, MirrorHandle]:
    """Read-only index of the node-keyed revision-v1 partial clones."""
    handles: dict[str, MirrorHandle] = {}
    if not snapshot_path.is_file() or not cache_root.is_dir():
        return handles
    frame = pl.read_parquet(
        snapshot_path,
        columns=["state", "github_node_id", "canonical_repository", "pinned_default_tip_sha"],
    ).filter(pl.col("state") == "ELIGIBLE")
    for row in frame.iter_rows(named=True):
        node_id = row["github_node_id"]
        if not node_id:
            continue
        key = hashlib.sha256(str(node_id).encode()).hexdigest()
        mirror = cache_root / "repositories" / f"{key}.git"
        if not mirror.is_dir():
            continue
        handles[str(row["canonical_repository"]).lower()] = MirrorHandle(
            mirror.resolve(),
            MirrorSource.REVISION_V1_MIRROR,
            str(row["pinned_default_tip_sha"]),
            "revision_v1_snapshot",
        )
    return handles


def load_acquisition_records(clone_root: Path) -> dict[str, AcquisitionRecord]:
    records: dict[str, AcquisitionRecord] = {}
    directory = clone_root / "records"
    if not directory.is_dir():
        return records
    for path in sorted(directory.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload.pop("schema_version", None)
        record = AcquisitionRecord(**payload)
        records[record.repository.lower()] = record
    return records


def build_mirror_index(
    root: Path,
    *,
    forensic_evidence_directory: Path,
    revision_snapshot: Path,
    revision_cache_root: Path,
    clone_root: Path,
) -> MirrorIndex:
    """Priority: forensic full mirror, new clone, then revision-v1 partial clone.

    A new clone outranks a revision-v1 mirror because the revision-v1 cache is
    read-only and cannot serve a replay that needs lazily fetched blobs.
    """
    index = MirrorIndex()
    index.mirrors.update(load_revision_v1_mirrors(root, revision_snapshot, revision_cache_root))
    forensic = load_forensic_mirrors(root, forensic_evidence_directory)
    for key, record in load_acquisition_records(clone_root).items():
        destination = clone_root / "repositories" / f"{repository_key(record.repository)}.git"
        if record.state == AcquisitionState.COMPLETE and destination.is_dir() and record.tip_sha:
            index.mirrors[key] = MirrorHandle(
                destination.resolve(),
                MirrorSource.NEW_CLONE,
                record.tip_sha,
                "ls_remote_symref_head",
                record.ls_remote_at,
                record.default_ref,
            )
        else:
            index.failures[key] = record
    index.mirrors.update(forensic)
    return index


_CREDENTIAL_ENVIRONMENT = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
)


def public_git_environment() -> dict[str, str]:
    """Environment for public unauthenticated transport only (AMENDMENT-010)."""
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {*_CREDENTIAL_ENVIRONMENT, "GIT_ASKPASS"}
    }
    environment.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ASKPASS": "",
            "LC_ALL": "C",
        }
    )
    return environment


_PUBLIC_GIT_PREFIX = ["git", "-c", "credential.helper=", "-c", "core.askPass="]


def _utc_now() -> str:
    return datetime.now(tz=UTC).isoformat(timespec="seconds")


def git_version() -> str:
    completed = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    return completed.stdout.strip()


def parse_ls_remote_head(output: str) -> tuple[str | None, str | None]:
    """Parse ``git ls-remote --symref <url> HEAD`` into (symref, sha)."""
    symref: str | None = None
    sha: str | None = None
    for line in output.splitlines():
        if line.startswith("ref: "):
            symref = line[5:].split("\t", 1)[0].strip()
        elif line.endswith("\tHEAD"):
            candidate = line.split("\t", 1)[0].strip()
            if len(candidate) == 40 and all(c in "0123456789abcdef" for c in candidate):
                sha = candidate
    return symref, sha


def _classify_remote_failure(stderr: str) -> AcquisitionState:
    lowered = stderr.lower()
    unreachable_markers = (
        "not found",
        "could not read username",
        "terminal prompts disabled",
        "repository access blocked",
        "dmca",
        "returned error: 403",
        "returned error: 404",
        "does not appear to be a git repository",
        "access denied",
    )
    if any(marker in lowered for marker in unreachable_markers):
        return AcquisitionState.UNREACHABLE
    return AcquisitionState.FAILED


def directory_size_bytes(path: Path) -> int:
    total = 0
    for current, _directories, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(Path(current) / name).st_size
            except OSError:
                continue
    return total


def _kill_process_group(process: subprocess.Popen[str]) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        process.kill()
    process.wait()


def _write_record(clone_root: Path, record: AcquisitionRecord) -> None:
    path = clone_root / "records" / f"{repository_key(record.repository)}.json"
    atomic_write_text(path, json.dumps(record.payload(), indent=2, sort_keys=True) + "\n")


def acquire_repository(
    repository: str,
    clone_root: Path,
    *,
    timeout_seconds: float = 1800.0,
    size_limit_bytes: int = RESOURCE_BOUND_BYTES,
    ls_remote_timeout_seconds: float = 120.0,
    poll_seconds: float = 1.0,
    remote_url_template: str = PUBLIC_URL_TEMPLATE,
    previous_attempts: int = 0,
) -> AcquisitionRecord:
    """Pin the default tip with ``ls-remote --symref`` and fetch a blob:none clone.

    Every failure becomes a recorded state. None of them is ever negative evidence.
    The partial directory is deleted on failure so the cache holds only complete clones.
    """
    key = repository_key(repository)
    url = remote_url_template.format(repository=repository)
    environment = public_git_environment()
    started = time.monotonic()
    started_at = _utc_now()
    version = git_version()
    attempts = previous_attempts + 1

    def finish(
        state: AcquisitionState,
        *,
        default_ref: str | None = None,
        tip: str | None = None,
        ls_remote_at: str | None = None,
        size: int | None = None,
        error: str | None = None,
    ) -> AcquisitionRecord:
        reason = (
            "COMPLETE"
            if state is AcquisitionState.COMPLETE
            else (ACQUISITION_REASON_CODES[state.value])
        )
        record = AcquisitionRecord(
            repository=repository,
            remote_url=url,
            state=state.value,
            reason_code=reason,
            default_ref=default_ref,
            tip_sha=tip,
            ls_remote_at=ls_remote_at,
            started_at=started_at,
            completed_at=_utc_now(),
            size_bytes=size,
            duration_seconds=round(time.monotonic() - started, 3),
            attempts=attempts,
            git_version=version,
            error=error,
        )
        _write_record(clone_root, record)
        return record

    ls_remote_at = _utc_now()
    try:
        listing = subprocess.run(
            [*_PUBLIC_GIT_PREFIX, "ls-remote", "--symref", url, "HEAD"],
            capture_output=True,
            text=True,
            env=environment,
            timeout=ls_remote_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return finish(
            AcquisitionState.TIMEOUT, ls_remote_at=ls_remote_at, error="ls-remote timeout"
        )
    if listing.returncode != 0:
        return finish(
            _classify_remote_failure(listing.stderr),
            ls_remote_at=ls_remote_at,
            error=listing.stderr.strip()[-500:],
        )
    default_ref, tip = parse_ls_remote_head(listing.stdout)
    if tip is None:
        return finish(
            AcquisitionState.UNREACHABLE,
            default_ref=default_ref,
            ls_remote_at=ls_remote_at,
            error="remote advertises no HEAD commit",
        )

    destination = clone_root / "repositories" / f"{key}.git"
    partial = clone_root / "repositories" / f"{key}.git.partial"
    for stale in (partial, destination):
        if stale.exists():
            shutil.rmtree(stale)
    partial.parent.mkdir(parents=True, exist_ok=True)
    pinned_ref = f"refs/sbomtrail/pinned/{tip}"
    setup = (
        [*_PUBLIC_GIT_PREFIX, "init", "--bare", "--quiet", str(partial)],
        [*_PUBLIC_GIT_PREFIX, "-C", str(partial), "remote", "add", "origin", url],
        [*_PUBLIC_GIT_PREFIX, "-C", str(partial), "config", "remote.origin.promisor", "true"],
        [
            *_PUBLIC_GIT_PREFIX,
            "-C",
            str(partial),
            "config",
            "remote.origin.partialclonefilter",
            "blob:none",
        ],
    )
    for command in setup:
        completed = subprocess.run(
            command, capture_output=True, text=True, env=environment, check=False
        )
        if completed.returncode != 0:
            shutil.rmtree(partial, ignore_errors=True)
            return finish(
                AcquisitionState.FAILED,
                default_ref=default_ref,
                tip=tip,
                ls_remote_at=ls_remote_at,
                error=completed.stderr.strip()[-500:],
            )
    process = subprocess.Popen(
        [
            *_PUBLIC_GIT_PREFIX,
            "-C",
            str(partial),
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--quiet",
            "--filter=blob:none",
            "origin",
            f"+{tip}:{pinned_ref}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout_seconds
    exceeded: AcquisitionState | None = None
    while process.poll() is None:
        if time.monotonic() >= deadline:
            exceeded = AcquisitionState.TIMEOUT
        elif directory_size_bytes(partial) > size_limit_bytes:
            exceeded = AcquisitionState.RESOURCE_BOUND
        if exceeded is not None:
            _kill_process_group(process)
            break
        time.sleep(poll_seconds)
    stderr = process.stderr.read() if process.stderr is not None else ""
    size = directory_size_bytes(partial)
    if exceeded is None and size > size_limit_bytes:
        exceeded = AcquisitionState.RESOURCE_BOUND
    if exceeded is not None:
        shutil.rmtree(partial, ignore_errors=True)
        return finish(
            exceeded,
            default_ref=default_ref,
            tip=tip,
            ls_remote_at=ls_remote_at,
            size=size,
            error=f"{exceeded.value} at {size} bytes",
        )
    if process.returncode != 0:
        shutil.rmtree(partial, ignore_errors=True)
        return finish(
            _classify_remote_failure(stderr),
            default_ref=default_ref,
            tip=tip,
            ls_remote_at=ls_remote_at,
            size=size,
            error=stderr.strip()[-500:],
        )
    verification = subprocess.run(
        [*_PUBLIC_GIT_PREFIX, "-C", str(partial), "rev-parse", "--verify", f"{tip}^{{commit}}"],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )
    if verification.returncode != 0 or verification.stdout.strip() != tip:
        shutil.rmtree(partial, ignore_errors=True)
        return finish(
            AcquisitionState.FAILED,
            default_ref=default_ref,
            tip=tip,
            ls_remote_at=ls_remote_at,
            size=size,
            error="pinned tip does not resolve after fetch",
        )
    os.replace(partial, destination)
    return finish(
        AcquisitionState.COMPLETE,
        default_ref=default_ref,
        tip=tip,
        ls_remote_at=ls_remote_at,
        size=directory_size_bytes(destination),
    )


def acquire_pending(
    repositories: Sequence[str],
    clone_root: Path,
    *,
    max_attempts: int = 2,
    **options: Any,
) -> list[AcquisitionRecord]:
    """Resumable sequential pass: terminal records are kept, retryable ones retried."""
    existing = load_acquisition_records(clone_root)
    results: list[AcquisitionRecord] = []
    for repository in repositories:
        previous = existing.get(repository.lower())
        if previous is not None:
            state = AcquisitionState(previous.state)
            destination = clone_root / "repositories" / f"{repository_key(repository)}.git"
            complete_on_disk = state is not AcquisitionState.COMPLETE or destination.is_dir()
            if state in TERMINAL_ACQUISITION_STATES and complete_on_disk:
                results.append(previous)
                continue
            if previous.attempts >= max_attempts and state is not AcquisitionState.COMPLETE:
                results.append(previous)
                continue
        record = acquire_repository(
            repository,
            clone_root,
            previous_attempts=previous.attempts if previous is not None else 0,
            **options,
        )
        LOGGER.info(
            "acquisition_finished",
            extra={
                "repository": repository,
                "state": record.state,
                "size_bytes": record.size_bytes,
                "duration_seconds": record.duration_seconds,
            },
        )
        results.append(record)
    return results


# ---------------------------------------------------------------------------
# Replay and mechanism
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PairReplay:
    classification: str
    reason_code: str
    pre_boundary: date
    pre_commit: str | None
    pre_committer_date: date | None
    evidence_paths: tuple[str, ...]
    dependency_family: str | None
    history_complete: bool
    project_history_complete: bool
    state_count: int


def _pre_boundary(proxy: date, window_months: int) -> date:
    proxy_at = datetime.combine(proxy, datetime.min.time(), tzinfo=UTC)
    return shift_utc_calendar_months(proxy_at, -window_months).date()


def _indeterminate(proxy: date, reason: str, *, window_months: int = WINDOW_MONTHS) -> PairReplay:
    return PairReplay(
        EvidenceClassification.INDETERMINATE.value,
        reason,
        _pre_boundary(proxy, window_months),
        None,
        None,
        (),
        None,
        False,
        False,
        0,
    )


def _replay_from_history(
    history: FirstParentHistory,
    ecosystem: str,
    proxy: date,
    window_months: int,
) -> PairReplay:
    spec = FROZEN_BENCHMARK_PATH_SPECS.get(ecosystem)
    if spec is None:
        return _indeterminate(proxy, "unsupported_frozen_ecosystem", window_months=window_months)
    proxy_at = datetime.combine(proxy, datetime.min.time(), tzinfo=UTC)
    project_history = scan_project_history_dag_compatibility(
        history,
        spec,
        cutoff=shift_utc_calendar_months(proxy_at, -window_months).date(),
    )
    result = assess_dependency_evidence(
        project_history,
        proxy_at=proxy_at,
        window_months=window_months,
        mode=DependencyEvidenceMode.BENCHMARK_PRE_WINDOW,
    )
    occurrence = result.pre_occurrence
    evidence_paths: tuple[str, ...] = ()
    if occurrence is not None:
        evidence_paths = tuple(
            sorted(
                {
                    item.dependency_path
                    for item in project_history.occurrences
                    if item.state.sha == occurrence.state.sha
                }
            )
        )
    return PairReplay(
        result.classification.value,
        result.reason_code,
        result.pre_boundary,
        occurrence.state.sha if occurrence else None,
        occurrence.state.committer_at.date() if occurrence else None,
        evidence_paths,
        occurrence.dependency_family if occurrence else None,
        history.complete,
        project_history.complete,
        len(history.states),
    )


@contextmanager
def _patched_environment(overrides: Mapping[str, str | None]) -> Iterator[None]:
    saved = {key: os.environ.get(key) for key in overrides}
    try:
        for key, value in overrides.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def replay_repository(
    mirror: Path,
    tip: str,
    requests: Sequence[tuple[str, date]],
    *,
    window_months: int = WINDOW_MONTHS,
    allow_lazy_fetch: bool = False,
) -> list[PairReplay]:
    """Replay one repository for several (ecosystem, proxy) pairs, scanning history once.

    The classification path is the unchanged benchmark replay: complete default-tip
    DAG, frozen path families, same-directory manifest, committer date on or before
    ``proxy - window_months``.

    Read-only mirrors (default) run with ``GIT_NO_LAZY_FETCH=1``: a missing object
    becomes an incomplete (indeterminate) history and the mirror is never written.
    Git's default rename detection in ``git log --name-only`` can need blobs of a
    blob:none partial clone, as it did in the frozen replay. Clones created by this
    analysis therefore run with ``allow_lazy_fetch=True``, which lets Git fetch those
    blobs from the public remote under unauthenticated transport only.
    """
    if allow_lazy_fetch:
        overrides: dict[str, str | None] = {
            key: value for key, value in public_git_environment().items()
        }
        overrides["GIT_NO_LAZY_FETCH"] = None
        for key in _CREDENTIAL_ENVIRONMENT:
            overrides[key] = None
        overrides["GIT_ASKPASS"] = ""
    else:
        overrides = {"GIT_NO_LAZY_FETCH": "1"}
    with _patched_environment(overrides):
        history = scan_default_tip_ancestry(mirror, tip)
        results: list[PairReplay] = []
        for ecosystem, proxy in requests:
            try:
                results.append(_replay_from_history(history, ecosystem, proxy, window_months))
            except (GitCommandError, OSError, ValueError, subprocess.SubprocessError) as error:
                results.append(
                    _indeterminate(
                        proxy,
                        f"REPLAY_EXCEPTION:{type(error).__name__}",
                        window_months=window_months,
                    )
                )
        return results


def probe_read_only_mirrors(
    pairs: Sequence[SignalPair],
    index: MirrorIndex,
) -> list[str]:
    """Repositories whose read-only revision-v1 mirror cannot serve a complete replay.

    The probe replays without lazy fetching, so nothing is written to the read-only
    cache. A repository returned here needs a new clone under this analysis.
    """
    wanted: dict[str, list[SignalPair]] = defaultdict(list)
    for pair in pairs:
        if pair.ecosystem != "Maven":
            wanted[pair.repository].append(pair)
    incomplete: list[str] = []
    for repository in sorted(wanted):
        handle = index.lookup(repository)
        if handle is None or handle.source is not MirrorSource.REVISION_V1_MIRROR:
            continue
        replays = replay_repository(
            handle.path,
            handle.tip_sha,
            [(pair.ecosystem, pair.proxy_date) for pair in wanted[repository]],
        )
        if any(
            replay.classification == EvidenceClassification.INDETERMINATE.value
            for replay in replays
        ):
            incomplete.append(repository)
    return incomplete


def count_path_commits(mirror: Path, tip: str, path: str) -> int:
    """Number of default-tip commits that touch one exact path."""
    environment = os.environ.copy()
    environment.update({"GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"})
    completed = subprocess.run(
        ["git", "-C", str(mirror), "rev-list", "--count", tip, "--", f":(literal){path}"],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )
    if completed.returncode != 0:
        raise GitCommandError(f"rev-list --count failed for {path}: {completed.stderr.strip()}")
    return int(completed.stdout.strip())


def classify_mechanism(
    evidence_paths: Sequence[str],
    recorded_lock_paths: Sequence[str],
    count_commits: Callable[[str], int],
) -> tuple[Mechanism, int | None]:
    """Fixed mechanism rule for BOUNDED_NEGATIVE_REPLAY_POSITIVE.

    ``evidence_paths`` are the qualifying paths of the replay's evidence state.
    The path is absent when none of them is in the recorded snapshot-derived
    candidate set. Absent with any root path is ``root_or_mixed``. Absent with only
    nested paths is ``nested_only``. Present (at least one evidence path recorded)
    with a path history beyond 100 commits is ``history_cap``. Everything else is
    ``other``. The second value is the largest commit count among present paths.
    """
    if not evidence_paths:
        return Mechanism.OTHER, None
    recorded = set(recorded_lock_paths)
    present = [path for path in evidence_paths if path in recorded]
    if not present:
        if any("/" not in path for path in evidence_paths):
            return Mechanism.ROOT_OR_MIXED, None
        return Mechanism.NESTED_ONLY, None
    largest = max(count_commits(path) for path in present)
    if largest > HISTORY_CAP_COMMITS:
        return Mechanism.HISTORY_CAP, largest
    return Mechanism.OTHER, largest


def classify_outcome(
    *,
    bounded_positive: bool,
    ecosystem: str,
    replay_classification: str | None,
) -> DiscrepancyOutcome:
    if ecosystem == "Maven":
        return DiscrepancyOutcome.NOT_COMPARABLE
    if replay_classification not in {
        EvidenceClassification.POSITIVE.value,
        EvidenceClassification.NEGATIVE.value,
    }:
        return DiscrepancyOutcome.REPLAY_INDETERMINATE
    replay_positive = replay_classification == EvidenceClassification.POSITIVE.value
    if bounded_positive == replay_positive:
        return DiscrepancyOutcome.AGREE
    if replay_positive:
        return DiscrepancyOutcome.BOUNDED_NEGATIVE_REPLAY_POSITIVE
    return DiscrepancyOutcome.BOUNDED_POSITIVE_REPLAY_NEGATIVE


# ---------------------------------------------------------------------------
# Pair results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PairResult:
    pair_id: str
    canonical_repository: str
    ecosystem: str
    introduction_proxy_date: date
    created_date: date | None
    window_stratum: str
    plausible_pre_post: bool
    attrition_auditable: bool
    bounded_classification: str
    bounded_earliest_lock_date: date | None
    bounded_rule_recomputed_positive: bool
    bounded_history_method: str
    recorded_lock_paths: tuple[str, ...]
    replay_classification: str
    replay_reason_code: str
    replay_pre_boundary: date
    replay_pre_commit: str | None
    replay_pre_committer_date: date | None
    replay_evidence_paths: tuple[str, ...]
    replay_dependency_family: str | None
    history_complete: bool
    default_tip_dag_commit_count: int
    outcome: str
    mechanism: str | None
    mechanism_max_path_commit_count: int | None
    mirror_source: str
    mirror_path: str | None
    tip_sha: str | None
    tip_source: str | None
    tip_acquired_at: str | None
    default_ref: str | None


def _relative(root: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def _skeleton(
    pair: SignalPair, replay: PairReplay, handle: MirrorHandle | None, root: Path
) -> dict[str, Any]:
    outcome = classify_outcome(
        bounded_positive=pair.bounded_positive,
        ecosystem=pair.ecosystem,
        replay_classification=replay.classification,
    )
    return {
        "pair_id": pair.pair_id,
        "canonical_repository": pair.repository,
        "ecosystem": pair.ecosystem,
        "introduction_proxy_date": pair.proxy_date,
        "created_date": pair.created_date,
        "window_stratum": window_stratum(pair).value,
        "plausible_pre_post": pair.plausible_pre_post,
        "attrition_auditable": pair.attrition_auditable,
        "bounded_classification": (
            EvidenceClassification.POSITIVE.value
            if pair.bounded_positive
            else EvidenceClassification.NEGATIVE.value
        ),
        "bounded_earliest_lock_date": pair.bounded_earliest_lock_date,
        "bounded_rule_recomputed_positive": bounded_rule_recomputed(pair),
        "bounded_history_method": pair.bounded_history_method,
        "recorded_lock_paths": pair.recorded_lock_paths,
        "replay_classification": replay.classification,
        "replay_reason_code": replay.reason_code,
        "replay_pre_boundary": replay.pre_boundary,
        "replay_pre_commit": replay.pre_commit,
        "replay_pre_committer_date": replay.pre_committer_date,
        "replay_evidence_paths": replay.evidence_paths,
        "replay_dependency_family": replay.dependency_family,
        "history_complete": replay.history_complete and replay.project_history_complete,
        "default_tip_dag_commit_count": replay.state_count,
        "outcome": outcome.value,
        "mechanism": None,
        "mechanism_max_path_commit_count": None,
        "mirror_source": handle.source.value if handle else MirrorSource.NONE.value,
        "mirror_path": _relative(root, handle.path) if handle else None,
        "tip_sha": handle.tip_sha if handle else None,
        "tip_source": handle.tip_source if handle else None,
        "tip_acquired_at": handle.acquired_at if handle else None,
        "default_ref": handle.default_ref if handle else None,
    }


NOT_RUN = "NOT_RUN"
MAVEN_REASON = "MAVEN_NO_RESOLVED_LOCK_FAMILY"


def _unavailable_replay(pair: SignalPair, reason: str) -> PairReplay:
    replay = _indeterminate(pair.proxy_date, reason)
    return replay


def evaluate_pairs(
    pairs: Sequence[SignalPair],
    index: MirrorIndex,
    root: Path,
    *,
    progress: Callable[[int, int, str], None] | None = None,
) -> list[PairResult]:
    """Evaluate every pair. A repository is replayed once for all its comparable pairs."""
    by_repository: dict[str, list[SignalPair]] = defaultdict(list)
    for pair in pairs:
        by_repository[pair.repository].append(pair)
    results: dict[str, PairResult] = {}
    for position, repository in enumerate(sorted(by_repository), start=1):
        group = by_repository[repository]
        handle = index.lookup(repository)
        comparable = [pair for pair in group if pair.ecosystem != "Maven"]
        replays: dict[str, PairReplay] = {}
        if comparable:
            if handle is None:
                failure = index.failure(repository)
                reason = (
                    ACQUISITION_REASON_CODES.get(failure.state, "NOT_ACQUIRED")
                    if failure is not None
                    else "NOT_ACQUIRED"
                )
                for pair in comparable:
                    replays[pair.pair_id] = _unavailable_replay(pair, reason)
            else:
                replayed = replay_repository(
                    handle.path,
                    handle.tip_sha,
                    [(pair.ecosystem, pair.proxy_date) for pair in comparable],
                    allow_lazy_fetch=handle.source is MirrorSource.NEW_CLONE,
                )
                for pair, replay in zip(comparable, replayed, strict=True):
                    replays[pair.pair_id] = replay
        for pair in group:
            if pair.ecosystem == "Maven":
                maven = PairReplay(
                    NOT_RUN,
                    MAVEN_REASON,
                    _pre_boundary(pair.proxy_date, WINDOW_MONTHS),
                    None,
                    None,
                    (),
                    None,
                    False,
                    False,
                    0,
                )
                row = _skeleton(pair, maven, handle, root)
            else:
                replay = replays[pair.pair_id]
                row = _skeleton(pair, replay, handle, root)
                if (
                    row["outcome"] == DiscrepancyOutcome.BOUNDED_NEGATIVE_REPLAY_POSITIVE.value
                    and handle is not None
                ):
                    mechanism, largest = classify_mechanism(
                        replay.evidence_paths,
                        pair.recorded_lock_paths,
                        partial(count_path_commits, handle.path, handle.tip_sha),
                    )
                    row["mechanism"] = mechanism.value
                    row["mechanism_max_path_commit_count"] = largest
            results[pair.pair_id] = PairResult(**row)
        if progress is not None:
            progress(position, len(by_repository), repository)
    return [results[pair.pair_id] for pair in pairs]


# ---------------------------------------------------------------------------
# Parity gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParityRow:
    case_id: str
    repository: str
    ecosystem: str
    exact_match: bool
    differences: tuple[str, ...]
    frozen: dict[str, str | None]
    observed: dict[str, str | None]


@dataclass(frozen=True)
class ParityResult:
    status: str
    expected_rows: int
    compared_rows: int
    exact_rows: int
    fields: tuple[str, ...]
    rows: tuple[ParityRow, ...]

    def payload(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "expected_rows": self.expected_rows,
            "compared_rows": self.compared_rows,
            "exact_rows": self.exact_rows,
            "fields": list(self.fields),
            "rows": [asdict(row) for row in self.rows],
        }


PARITY_FIELDS = ("classification", "reason_code", "pre_boundary", "pre_commit")
PARITY_EXPECTED_ROWS = 25


def _text(value: object) -> str | None:
    return None if value is None else str(value)


def run_parity_gate(
    pairs: Sequence[SignalPair],
    index: MirrorIndex,
    frozen_replay_path: Path,
    *,
    expected_rows: int = PARITY_EXPECTED_ROWS,
) -> ParityResult:
    """Reproduce the local-Git rows of the frozen benchmark replay exactly.

    The new pair loader supplies the proxy date, the new mirror index supplies the
    mirror and pinned tip, and the new replay supplies the measurement. Nothing from
    the frozen replay is used as input except the case identity and the expected
    values being compared.
    """
    frozen = [
        row
        for row in pq.read_table(frozen_replay_path).to_pylist()
        if row["mapping_status"] == "READY"
    ]
    pair_lookup = {(pair.repository, pair.ecosystem): pair for pair in pairs}
    rows: list[ParityRow] = []
    for row in sorted(frozen, key=lambda item: str(item["case_id"])):
        repository = str(row["canonical_repository"])
        ecosystem = str(row["ecosystem"])
        expected = {
            "classification": _text(row["classification"]),
            "reason_code": _text(row["reason_code"]),
            "pre_boundary": _text(row["pre_boundary"]),
            "pre_commit": _text(row["pre_commit"]),
        }
        pair = pair_lookup.get((repository, ecosystem))
        handle = index.lookup(repository)
        differences: list[str] = []
        observed: dict[str, str | None] = {name: None for name in PARITY_FIELDS}
        if pair is None:
            differences.append("pair_not_in_loaded_universe")
        elif handle is None or handle.source is not MirrorSource.FORENSIC_MIRROR:
            differences.append("forensic_mirror_not_resolved")
        else:
            if str(pair.proxy_date) != str(row["introduction_proxy_date"]):
                differences.append("introduction_proxy_date")
            if handle.tip_sha != row["pinned_tip"]:
                differences.append("pinned_tip")
            if handle.path.name != Path(str(row["mirror_path"])).name:
                differences.append("mirror_basename")
            replay = replay_repository(handle.path, handle.tip_sha, [(ecosystem, pair.proxy_date)])[
                0
            ]
            observed = {
                "classification": replay.classification,
                "reason_code": replay.reason_code,
                "pre_boundary": str(replay.pre_boundary),
                "pre_commit": replay.pre_commit,
            }
            differences.extend(name for name in PARITY_FIELDS if observed[name] != expected[name])
        rows.append(
            ParityRow(
                str(row["case_id"]),
                repository,
                ecosystem,
                not differences,
                tuple(differences),
                expected,
                observed,
            )
        )
    exact = sum(row.exact_match for row in rows)
    passed = len(rows) == expected_rows and exact == expected_rows
    return ParityResult(
        "PASS" if passed else "FAIL",
        expected_rows,
        len(rows),
        exact,
        PARITY_FIELDS,
        tuple(rows),
    )


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def cluster_bootstrap_interval(
    clusters: Mapping[str, tuple[int, int]],
    *,
    seed: int = BOOTSTRAP_SEED,
    replicates: int = BOOTSTRAP_REPLICATES,
) -> tuple[float, float, int] | None:
    """Percentile 95% interval for sum(disagree)/sum(determinate), resampling repositories.

    ``clusters`` maps repository to (determinate_pairs, disagreements). Replicates
    whose resample has no determinate pair are dropped and counted out.
    """
    keys = sorted(clusters)
    if not keys or sum(clusters[key][0] for key in keys) == 0:
        return None
    generator = random.Random(seed)
    rates: list[float] = []
    for _ in range(replicates):
        sample = generator.choices(keys, k=len(keys))
        determinate = sum(clusters[key][0] for key in sample)
        if determinate == 0:
            continue
        rates.append(sum(clusters[key][1] for key in sample) / determinate)
    if not rates:
        return None
    rates.sort()

    def percentile(fraction: float) -> float:
        position = fraction * (len(rates) - 1)
        lower = int(position)
        upper = min(lower + 1, len(rates) - 1)
        return rates[lower] + (rates[upper] - rates[lower]) * (position - lower)

    return percentile(0.025), percentile(0.975), len(rates)


SUMMARY_COLUMNS = (
    "scope",
    "ecosystem",
    "window_stratum",
    "n_pairs",
    "n_repositories",
    "n_agree",
    "n_bounded_negative_replay_positive",
    "n_bounded_positive_replay_negative",
    "n_replay_indeterminate",
    "n_not_comparable",
    "n_determinate",
    "n_disagree",
    "disagreement_rate",
    "wilson_low",
    "wilson_high",
    "bootstrap_low",
    "bootstrap_high",
    "bootstrap_valid_replicates",
    "bound_low_indeterminate_agree",
    "bound_high_indeterminate_disagree",
)


def _summary_row(
    scope: str,
    ecosystem: str,
    stratum: str,
    results: Sequence[PairResult],
) -> dict[str, Any]:
    outcomes = Counter(result.outcome for result in results)
    n_agree = outcomes[DiscrepancyOutcome.AGREE.value]
    n_neg_pos = outcomes[DiscrepancyOutcome.BOUNDED_NEGATIVE_REPLAY_POSITIVE.value]
    n_pos_neg = outcomes[DiscrepancyOutcome.BOUNDED_POSITIVE_REPLAY_NEGATIVE.value]
    n_indeterminate = outcomes[DiscrepancyOutcome.REPLAY_INDETERMINATE.value]
    determinate = n_agree + n_neg_pos + n_pos_neg
    disagree = n_neg_pos + n_pos_neg
    clusters: dict[str, tuple[int, int]] = {}
    for result in results:
        if result.outcome in {
            DiscrepancyOutcome.AGREE.value,
            DiscrepancyOutcome.BOUNDED_NEGATIVE_REPLAY_POSITIVE.value,
            DiscrepancyOutcome.BOUNDED_POSITIVE_REPLAY_NEGATIVE.value,
        }:
            n, d = clusters.get(result.canonical_repository, (0, 0))
            clusters[result.canonical_repository] = (
                n + 1,
                d + (result.outcome != DiscrepancyOutcome.AGREE.value),
            )
    row: dict[str, Any] = {
        "scope": scope,
        "ecosystem": ecosystem,
        "window_stratum": stratum,
        "n_pairs": len(results),
        "n_repositories": len({result.canonical_repository for result in results}),
        "n_agree": n_agree,
        "n_bounded_negative_replay_positive": n_neg_pos,
        "n_bounded_positive_replay_negative": n_pos_neg,
        "n_replay_indeterminate": n_indeterminate,
        "n_not_comparable": outcomes[DiscrepancyOutcome.NOT_COMPARABLE.value],
        "n_determinate": determinate,
        "n_disagree": disagree,
        "disagreement_rate": None,
        "wilson_low": None,
        "wilson_high": None,
        "bootstrap_low": None,
        "bootstrap_high": None,
        "bootstrap_valid_replicates": None,
        "bound_low_indeterminate_agree": None,
        "bound_high_indeterminate_disagree": None,
    }
    if determinate > 0:
        interval = wilson_interval(disagree, determinate)
        row["disagreement_rate"] = disagree / determinate
        row["wilson_low"] = interval.lower
        row["wilson_high"] = interval.upper
        boot = cluster_bootstrap_interval(clusters)
        if boot is not None:
            row["bootstrap_low"], row["bootstrap_high"], row["bootstrap_valid_replicates"] = boot
        total = determinate + n_indeterminate
        row["bound_low_indeterminate_agree"] = disagree / total
        row["bound_high_indeterminate_disagree"] = (disagree + n_indeterminate) / total
    return row


INFORMATIVE_STRATA = (WindowStratum.TWELVE_MONTH.value, WindowStratum.OTHER.value)


def build_summary(results: Sequence[PairResult]) -> list[dict[str, Any]]:
    """Headline plus every ecosystem and stratum cut.

    The headline pools informative strata (twelve_month and other) and the two
    comparable ecosystems. The structurally negative stratum is reported
    separately and is never part of the headline.
    """
    rows: list[dict[str, Any]] = []
    informative = [r for r in results if r.window_stratum in INFORMATIVE_STRATA]
    rows.append(
        _summary_row(
            "headline",
            "npm+PyPI",
            "twelve_month+other",
            [r for r in informative if r.ecosystem != "Maven"],
        )
    )
    rows.append(_summary_row("all_pairs", "all", "all", list(results)))
    ecosystems = sorted({r.ecosystem for r in results})
    strata = [s.value for s in WindowStratum]
    for stratum in strata:
        rows.append(
            _summary_row(
                "stratum",
                "all",
                stratum,
                [r for r in results if r.window_stratum == stratum],
            )
        )
    for ecosystem in ecosystems:
        rows.append(
            _summary_row(
                "ecosystem_informative",
                ecosystem,
                "twelve_month+other",
                [r for r in informative if r.ecosystem == ecosystem],
            )
        )
        for stratum in strata:
            subset = [
                r for r in results if r.ecosystem == ecosystem and r.window_stratum == stratum
            ]
            if subset:
                rows.append(_summary_row("ecosystem_stratum", ecosystem, stratum, subset))
    return rows


MECHANISM_COLUMNS = (
    "ecosystem",
    "window_stratum",
    "bounded_history_method",
    "mechanism",
    "n_pairs",
)


def build_mechanism_counts(results: Sequence[PairResult]) -> list[dict[str, Any]]:
    counts: Counter[tuple[str, str, str, str]] = Counter()
    for result in results:
        if result.mechanism is not None:
            counts[
                (
                    result.ecosystem,
                    result.window_stratum,
                    result.bounded_history_method,
                    result.mechanism,
                )
            ] += 1
    return [
        dict(zip(MECHANISM_COLUMNS[:-1], key, strict=True), n_pairs=count)
        for key, count in sorted(counts.items())
    ]


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

_STRING_LIST = pa.list_(pa.string())

PAIR_FIELD_DESCRIPTIONS: dict[str, str] = {
    "pair_id": "Stable identifier derived from repository and ecosystem.",
    "canonical_repository": "Lower-case canonical owner/name from the frozen Phase 2 audit.",
    "ecosystem": "npm, Maven, or PyPI.",
    "introduction_proxy_date": "Recorded workflow-path introduction proxy date.",
    "created_date": "Recorded repository creation date.",
    "window_stratum": "structurally_negative if created after proxy minus 365 days, else "
    "twelve_month if the recorded plausible twelve-month pre/post flag holds, else other.",
    "plausible_pre_post": "Recorded plausible pre/post observability flag.",
    "attrition_auditable": "Whether the pair passes the publication attrition auditable filter.",
    "bounded_classification": "Recorded original bounded lock-path classification.",
    "bounded_earliest_lock_date": "Recorded earliest lock-path commit date from the bounded audit.",
    "bounded_rule_recomputed_positive": "Date-level recomputation of the bounded rule "
    "(consistency check only, not used for classification).",
    "bounded_history_method": "graphql_history_first_100 (code-search path) or "
    "rest_commits_last_page (seed path).",
    "recorded_lock_paths": "Snapshot-derived candidate resolved-lock paths recorded by the audit.",
    "replay_classification": "Frozen complete-history replay classification, NOT_RUN for Maven.",
    "replay_reason_code": "Replay reason code or acquisition reason code.",
    "replay_pre_boundary": "Proxy minus twelve calendar months.",
    "replay_pre_commit": "Commit of the replay evidence state, if positive.",
    "replay_pre_committer_date": "Committer date of the replay evidence state.",
    "replay_evidence_paths": "Qualifying dependency paths in the replay evidence state.",
    "replay_dependency_family": "Dependency family of the replay evidence occurrence.",
    "history_complete": "Whether history and tree enumeration were complete.",
    "default_tip_dag_commit_count": "Number of commits enumerated in the default-tip DAG.",
    "outcome": "AGREE, BOUNDED_NEGATIVE_REPLAY_POSITIVE, BOUNDED_POSITIVE_REPLAY_NEGATIVE, "
    "REPLAY_INDETERMINATE, or NOT_COMPARABLE.",
    "mechanism": "Fixed-rule mechanism, defined only for BOUNDED_NEGATIVE_REPLAY_POSITIVE.",
    "mechanism_max_path_commit_count": "Largest commit count among evidence paths that were "
    "in the recorded candidate set.",
    "mirror_source": "existing_forensic_mirror, existing_revision_v1_mirror, new_clone, or none.",
    "mirror_path": "Mirror path relative to the repository root.",
    "tip_sha": "Pinned default-branch tip used for replay.",
    "tip_source": "recorded_forensic_evidence, revision_v1_snapshot, or ls_remote_symref_head.",
    "tip_acquired_at": "UTC timestamp of the ls-remote pin for new clones, else null.",
    "default_ref": "Default branch reference recorded at pinning, when known.",
}

PAIR_SCHEMA = pa.schema(
    [
        pa.field("pair_id", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("introduction_proxy_date", pa.date32(), nullable=False),
        pa.field("created_date", pa.date32()),
        pa.field("window_stratum", pa.string(), nullable=False),
        pa.field("plausible_pre_post", pa.bool_(), nullable=False),
        pa.field("attrition_auditable", pa.bool_(), nullable=False),
        pa.field("bounded_classification", pa.string(), nullable=False),
        pa.field("bounded_earliest_lock_date", pa.date32()),
        pa.field("bounded_rule_recomputed_positive", pa.bool_(), nullable=False),
        pa.field("bounded_history_method", pa.string(), nullable=False),
        pa.field("recorded_lock_paths", _STRING_LIST, nullable=False),
        pa.field("replay_classification", pa.string(), nullable=False),
        pa.field("replay_reason_code", pa.string(), nullable=False),
        pa.field("replay_pre_boundary", pa.date32(), nullable=False),
        pa.field("replay_pre_commit", pa.string()),
        pa.field("replay_pre_committer_date", pa.date32()),
        pa.field("replay_evidence_paths", _STRING_LIST, nullable=False),
        pa.field("replay_dependency_family", pa.string()),
        pa.field("history_complete", pa.bool_(), nullable=False),
        pa.field("default_tip_dag_commit_count", pa.int64(), nullable=False),
        pa.field("outcome", pa.string(), nullable=False),
        pa.field("mechanism", pa.string()),
        pa.field("mechanism_max_path_commit_count", pa.int64()),
        pa.field("mirror_source", pa.string(), nullable=False),
        pa.field("mirror_path", pa.string()),
        pa.field("tip_sha", pa.string()),
        pa.field("tip_source", pa.string()),
        pa.field("tip_acquired_at", pa.string()),
        pa.field("default_ref", pa.string()),
    ]
)

ACQUISITION_SCHEMA = pa.schema(
    [
        pa.field("repository", pa.string(), nullable=False),
        pa.field("remote_url", pa.string(), nullable=False),
        pa.field("state", pa.string(), nullable=False),
        pa.field("reason_code", pa.string(), nullable=False),
        pa.field("default_ref", pa.string()),
        pa.field("tip_sha", pa.string()),
        pa.field("ls_remote_at", pa.string()),
        pa.field("started_at", pa.string(), nullable=False),
        pa.field("completed_at", pa.string(), nullable=False),
        pa.field("size_bytes", pa.int64()),
        pa.field("duration_seconds", pa.float64(), nullable=False),
        pa.field("attempts", pa.int64(), nullable=False),
        pa.field("git_version", pa.string(), nullable=False),
        pa.field("error", pa.string()),
    ]
)


def _write_parquet(table: pa.Table, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    pq.write_table(table, temporary, compression="zstd")
    os.replace(temporary, destination)


def write_pair_table(results: Sequence[PairResult], destination: Path) -> str:
    rows = [asdict(result) for result in sorted(results, key=lambda r: r.pair_id)]
    for row in rows:
        row["recorded_lock_paths"] = list(row["recorded_lock_paths"])
        row["replay_evidence_paths"] = list(row["replay_evidence_paths"])
    _write_parquet(pa.Table.from_pylist(rows, schema=PAIR_SCHEMA), destination)
    return sha256_file(destination)


def write_acquisition_log(records: Iterable[AcquisitionRecord], destination: Path) -> str:
    rows = [asdict(record) for record in sorted(records, key=lambda r: r.repository.lower())]
    _write_parquet(pa.Table.from_pylist(rows, schema=ACQUISITION_SCHEMA), destination)
    return sha256_file(destination)


def _csv_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.6f}"
    return str(value)


def write_csv(rows: Sequence[Mapping[str, Any]], columns: Sequence[str], destination: Path) -> str:
    lines = [",".join(columns)]
    lines.extend(",".join(_csv_cell(row[column]) for column in columns) for row in rows)
    atomic_write_text(destination, "\n".join(lines) + "\n")
    return sha256_file(destination)


def schema_payload() -> dict[str, Any]:
    def describe(schema: pa.Schema, descriptions: Mapping[str, str]) -> list[dict[str, Any]]:
        return [
            {
                "name": item.name,
                "type": str(item.type),
                "nullable": item.nullable,
                "description": descriptions.get(item.name, ""),
            }
            for item in schema
        ]

    return {
        "schema_version": SCHEMA_VERSION,
        "provenance": "AMENDMENT-017 / ARD-051 label-free bounded-versus-complete lock-path "
        "discrepancy. A rate here compares two measurement procedures. It is not accuracy, "
        "not prevalence, not feasibility, and not an outcome.",
        "tables": {
            "lock_discrepancy_pairs.parquet": describe(PAIR_SCHEMA, PAIR_FIELD_DESCRIPTIONS),
            "lock_discrepancy_acquisition.parquet": describe(ACQUISITION_SCHEMA, {}),
        },
        "csv": {
            "lock_discrepancy_summary.csv": list(SUMMARY_COLUMNS),
            "lock_discrepancy_mechanisms.csv": list(MECHANISM_COLUMNS),
        },
    }


def write_json(payload: Mapping[str, Any], destination: Path) -> str:
    atomic_write_text(
        destination, json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n"
    )
    return sha256_file(destination)
