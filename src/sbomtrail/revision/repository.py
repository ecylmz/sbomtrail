"""Canonical repository snapshots for the revised measurement ledger."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sbomtrail.identity import normalize_github_repository


class RepositoryState(StrEnum):
    ELIGIBLE = "ELIGIBLE"
    EXCLUDED = "EXCLUDED"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class CanonicalRepositorySnapshot:
    requested_identity: str
    normalized_requested_identity: str
    canonical_repository: str | None
    github_node_id: str | None
    github_database_id: int | None
    html_url: str | None
    default_branch: str | None
    pinned_default_tip_sha: str | None
    redirect_alias_status: str
    state: RepositoryState
    reason_code: str


def snapshot_from_github_metadata(
    requested_identity: str,
    payload: dict[str, Any] | None,
    *,
    pinned_default_tip_sha: str | None,
    failure_reason: str | None = None,
) -> CanonicalRepositorySnapshot:
    """Convert one response into a canonical, non-boolean inclusion decision."""

    requested = normalize_github_repository(requested_identity)
    if payload is None:
        return CanonicalRepositorySnapshot(
            requested_identity=requested_identity,
            normalized_requested_identity=requested,
            canonical_repository=None,
            github_node_id=None,
            github_database_id=None,
            html_url=None,
            default_branch=None,
            pinned_default_tip_sha=None,
            redirect_alias_status="unresolved",
            state=RepositoryState.INDETERMINATE,
            reason_code=failure_reason or "REPOSITORY_METADATA_UNAVAILABLE",
        )
    canonical_raw = payload.get("full_name")
    if not isinstance(canonical_raw, str):
        raise ValueError("GitHub metadata lacks full_name")
    canonical = normalize_github_repository(canonical_raw)
    node_id = payload.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        raise ValueError("GitHub metadata lacks node_id")
    database_id = payload.get("id")
    if not isinstance(database_id, int):
        raise ValueError("GitHub metadata lacks integer id")
    state = RepositoryState.ELIGIBLE
    reason = "ELIGIBLE_PUBLIC_REPOSITORY"
    for key, reason_code in (
        ("fork", "FORK_EXCLUDED"),
        ("archived", "ARCHIVED_EXCLUDED"),
        ("disabled", "DISABLED_EXCLUDED"),
    ):
        if payload.get(key) is True:
            state = RepositoryState.EXCLUDED
            reason = reason_code
            break
    if state is RepositoryState.ELIGIBLE and not pinned_default_tip_sha:
        state = RepositoryState.INDETERMINATE
        reason = "DEFAULT_TIP_NOT_PINNED"
    return CanonicalRepositorySnapshot(
        requested_identity=requested_identity,
        normalized_requested_identity=requested,
        canonical_repository=canonical,
        github_node_id=node_id,
        github_database_id=database_id,
        html_url=payload.get("html_url"),
        default_branch=payload.get("default_branch"),
        pinned_default_tip_sha=pinned_default_tip_sha,
        redirect_alias_status="direct" if canonical == requested else "redirect_or_transfer",
        state=state,
        reason_code=reason,
    )
