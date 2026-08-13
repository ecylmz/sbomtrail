"""Complete first-parent history traversal over a pinned local Git repository.

The module intentionally has no commit-count limit. Similarity-based rename and
copy detection is exposed only as a diagnostic; scientific classification uses
the exact paths present in each first-parent tree state.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path


class GitFailure(StrEnum):
    NOT_A_REPOSITORY = "not_a_repository"
    TIP_DOES_NOT_RESOLVE = "tip_does_not_resolve"
    SHALLOW_REPOSITORY = "shallow_repository"
    ANCESTRY_ENUMERATION_FAILED = "ancestry_enumeration_failed"
    OBJECT_CHECK_FAILED = "object_check_failed"


@dataclass(frozen=True)
class CommitState:
    """One complete-tree state in oldest-to-newest first-parent order."""

    ordinal: int
    sha: str
    committer_at: datetime
    author_at: datetime


@dataclass(frozen=True)
class FirstParentHistory:
    repository: Path
    requested_tip: str
    resolved_tip: str | None
    states: tuple[CommitState, ...]
    failures: tuple[GitFailure, ...]

    @property
    def complete(self) -> bool:
        """Whether a negative/earliest-state decision may use this history."""
        return not self.failures and bool(self.states) and self.resolved_tip is not None


class LineageEventType(StrEnum):
    RENAME = "rename"
    COPY = "copy"


@dataclass(frozen=True)
class LineageDiagnostic:
    event_type: LineageEventType
    commit_sha: str
    source_path: str
    destination_path: str
    similarity_percent: int


@dataclass(frozen=True)
class LineageDiagnostics:
    events: tuple[LineageDiagnostic, ...]
    complete: bool
    errors: tuple[str, ...]


class GitCommandError(RuntimeError):
    """Raised for a failed local Git read."""


@dataclass(frozen=True)
class PathChange:
    status: str
    paths: tuple[str, ...]


def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
    )
    return environment


def _run_git(repository: Path, arguments: list[str], *, binary: bool = False) -> str | bytes:
    command = ["git", "-C", str(repository), *arguments]
    completed = subprocess.run(
        command,
        check=False,
        capture_output=True,
        env=_git_environment(),
    )
    if completed.returncode != 0:
        error = completed.stderr.decode("utf-8", errors="replace").strip()
        raise GitCommandError(f"{' '.join(command)} failed: {error}")
    if binary:
        return completed.stdout
    return completed.stdout.decode("utf-8", errors="surrogateescape")


def _parse_git_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"Git returned a timezone-naive timestamp: {value}")
    return parsed.astimezone(UTC)


def _scan_history(repository: Path, tip: str, *, first_parent: bool) -> FirstParentHistory:
    """Enumerate every requested ancestry state reachable from ``tip``.

    Failures are data: the function returns an incomplete history rather than
    silently treating an unavailable or shallow history as negative evidence.
    """
    repository = repository.resolve()
    failures: list[GitFailure] = []
    try:
        _run_git(repository, ["rev-parse", "--git-dir"])
    except GitCommandError:
        return FirstParentHistory(
            repository=repository,
            requested_tip=tip,
            resolved_tip=None,
            states=(),
            failures=(GitFailure.NOT_A_REPOSITORY,),
        )

    try:
        resolved_tip = str(
            _run_git(repository, ["rev-parse", "--verify", f"{tip}^{{commit}}"])
        ).strip()
    except GitCommandError:
        return FirstParentHistory(
            repository=repository,
            requested_tip=tip,
            resolved_tip=None,
            states=(),
            failures=(GitFailure.TIP_DOES_NOT_RESOLVE,),
        )

    try:
        shallow = str(_run_git(repository, ["rev-parse", "--is-shallow-repository"])).strip()
        if shallow != "false":
            failures.append(GitFailure.SHALLOW_REPOSITORY)
    except GitCommandError:
        failures.append(GitFailure.OBJECT_CHECK_FAILED)

    states: list[CommitState] = []
    try:
        # `git log` is the presentation wrapper around rev-list. These options
        # implement the frozen `rev-list --first-parent --reverse` state order.
        arguments = ["log"]
        if first_parent:
            arguments.append("--first-parent")
        else:
            arguments.append("--topo-order")
        arguments.extend(["--reverse", "--format=%H%x00%cI%x00%aI", resolved_tip])
        output = str(_run_git(repository, arguments))
        records = [line for line in output.splitlines() if line]
        for ordinal, record in enumerate(records):
            sha, committer_at, author_at = record.split("\x00")
            states.append(
                CommitState(
                    ordinal=ordinal,
                    sha=sha,
                    committer_at=_parse_git_datetime(committer_at),
                    author_at=_parse_git_datetime(author_at),
                )
            )
    except (GitCommandError, ValueError):
        failures.append(GitFailure.ANCESTRY_ENUMERATION_FAILED)
        states = []

    # Do not require unrelated historical blobs in a promisor/partial clone.
    # This measurement examines commit and tree states plus path names. Each
    # required tree is resolved by ``list_tree_paths`` and any missing examined
    # object makes ``ProjectHistory.complete`` false. Requiring every reachable
    # source blob would be both irrelevant to the construct and needlessly turn
    # a blob-filtered but tree-complete mirror into an indeterminate case.

    return FirstParentHistory(
        repository=repository,
        requested_tip=tip,
        resolved_tip=resolved_tip,
        states=tuple(states),
        failures=tuple(dict.fromkeys(failures)),
    )


def scan_first_parent_history(repository: Path, tip: str) -> FirstParentHistory:
    """Enumerate all first-parent states for the revised proxy construct."""

    return _scan_history(repository, tip, first_parent=True)


def scan_default_tip_ancestry(repository: Path, tip: str) -> FirstParentHistory:
    """Enumerate the full default-tip DAG for benchmark compatibility only."""

    return _scan_history(repository, tip, first_parent=False)


def list_tree_paths(history: FirstParentHistory, commit_sha: str) -> tuple[str, ...]:
    """Return every path in one tree; raise when any required tree is unavailable."""
    output = _run_git(
        history.repository,
        ["ls-tree", "-r", "--name-only", "-z", commit_sha],
        binary=True,
    )
    assert isinstance(output, bytes)
    paths = output.decode("utf-8", errors="surrogateescape").split("\x00")
    return tuple(path for path in paths if path)


def path_exists(history: FirstParentHistory, commit_sha: str, path: str) -> bool:
    """Check an exact tree entry without fetching or reading its blob."""
    try:
        output = _run_git(
            history.repository,
            ["ls-tree", "--name-only", "-z", commit_sha, "--", path],
            binary=True,
        )
    except GitCommandError:
        return False
    assert isinstance(output, bytes)
    return path.encode("utf-8", errors="surrogateescape") in output.split(b"\x00")


def read_blob(history: FirstParentHistory, commit_sha: str, path: str) -> bytes:
    """Read one scientifically examined blob, failing on missing promisor data."""

    output = _run_git(history.repository, ["show", f"{commit_sha}:{path}"], binary=True)
    assert isinstance(output, bytes)
    return output


def present_paths(
    history: FirstParentHistory,
    commit_sha: str,
    paths: tuple[str, ...],
) -> frozenset[str]:
    """Resolve many exact tree entries in one Git process without blob reads."""

    if not paths:
        return frozenset()
    output = _run_git(
        history.repository,
        ["ls-tree", "-r", "--name-only", "-z", commit_sha, "--", *paths],
        binary=True,
    )
    assert isinstance(output, bytes)
    return frozenset(
        part.decode("utf-8", errors="surrogateescape")
        for part in output.split(b"\x00")
        if part
    )


def changed_paths_by_commit(
    history: FirstParentHistory,
    *,
    pathspecs: tuple[str, ...] = (),
    first_parent: bool = True,
) -> dict[str, tuple[str, ...]]:
    """Return all first-parent changed paths in one NUL-safe Git traversal."""

    if history.resolved_tip is None:
        raise GitCommandError("history has no resolved tip")
    arguments = ["log"]
    arguments.append("--first-parent" if first_parent else "--full-history")
    arguments.extend([
        "--reverse",
        "--format=%x1e%H%x00",
        "--name-only",
        "-z",
        history.resolved_tip,
    ])
    if pathspecs:
        arguments.extend(["--", *pathspecs])
    output = _run_git(
        history.repository,
        arguments,
        binary=True,
    )
    assert isinstance(output, bytes)
    result: dict[str, tuple[str, ...]] = {}
    for raw_record in output.split(b"\x1e"):
        if not raw_record:
            continue
        sha_bytes, separator, path_bytes = raw_record.partition(b"\x00")
        if not separator:
            raise GitCommandError("malformed NUL-delimited git log record")
        sha = sha_bytes.decode("ascii")
        paths = tuple(
            part.decode("utf-8", errors="surrogateescape")
            for part in path_bytes.lstrip(b"\x00\n").split(b"\x00")
            if part
        )
        result[sha] = paths
    return result


def path_changes_by_commit(
    history: FirstParentHistory,
    *,
    pathspecs: tuple[str, ...],
) -> dict[str, tuple[PathChange, ...]]:
    """Return NUL-safe first-parent add/modify/delete/rename/copy records."""

    if history.resolved_tip is None:
        raise GitCommandError("history has no resolved tip")
    output = _run_git(
        history.repository,
        [
            "log",
            "--first-parent",
            "--reverse",
            "--diff-merges=first-parent",
            "--format=%x1e%H%x00",
            "--name-status",
            "-z",
            history.resolved_tip,
            "--",
            *pathspecs,
        ],
        binary=True,
    )
    assert isinstance(output, bytes)
    result: dict[str, tuple[PathChange, ...]] = {}
    for raw_record in output.split(b"\x1e"):
        if not raw_record:
            continue
        sha_bytes, separator, change_bytes = raw_record.partition(b"\x00")
        if not separator:
            raise GitCommandError("malformed NUL-delimited git log record")
        tokens = [token for token in change_bytes.lstrip(b"\x00\n").split(b"\x00") if token]
        changes: list[PathChange] = []
        index = 0
        while index < len(tokens):
            status = tokens[index].decode("ascii")
            path_count = 2 if status.startswith(("R", "C")) else 1
            raw_paths = tokens[index + 1 : index + 1 + path_count]
            if len(raw_paths) != path_count:
                raise GitCommandError("malformed name-status path record")
            changes.append(
                PathChange(
                    status,
                    tuple(
                        path.decode("utf-8", errors="surrogateescape") for path in raw_paths
                    ),
                )
            )
            index += 1 + path_count
        result[sha_bytes.decode("ascii")] = tuple(changes)
    return result


def collect_lineage_diagnostics(history: FirstParentHistory) -> LineageDiagnostics:
    """Collect heuristic rename/copy links without affecting material completeness."""
    events: list[LineageDiagnostic] = []
    errors: list[str] = []
    for parent, child in zip(history.states, history.states[1:], strict=False):
        try:
            output = _run_git(
                history.repository,
                [
                    "diff-tree",
                    "--no-commit-id",
                    "--name-status",
                    "-r",
                    "-z",
                    "--find-renames=50%",
                    "--find-copies=50%",
                    "--find-copies-harder",
                    parent.sha,
                    child.sha,
                ],
                binary=True,
            )
            assert isinstance(output, bytes)
            fields = output.decode("utf-8", errors="surrogateescape").split("\x00")
            index = 0
            while index < len(fields) and fields[index]:
                status = fields[index]
                index += 1
                if status.startswith(("R", "C")):
                    source_path, destination_path = fields[index : index + 2]
                    index += 2
                    event_type = (
                        LineageEventType.RENAME if status.startswith("R") else LineageEventType.COPY
                    )
                    events.append(
                        LineageDiagnostic(
                            event_type=event_type,
                            commit_sha=child.sha,
                            source_path=source_path,
                            destination_path=destination_path,
                            similarity_percent=int(status[1:] or "0"),
                        )
                    )
                else:
                    index += 1
        except (GitCommandError, ValueError, IndexError) as error:
            errors.append(f"{child.sha}:{error}")
    return LineageDiagnostics(
        events=tuple(events),
        complete=not errors,
        errors=tuple(errors),
    )
