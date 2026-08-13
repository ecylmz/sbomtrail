"""Outcome-free temporal primitives for the revised feasibility measurement."""

from __future__ import annotations

import calendar
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum

from sbomtrail.revision.local_git import CommitState, FirstParentHistory


class EvidenceClassification(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class IntroductionProxyResult:
    classification: EvidenceClassification
    commit: CommitState | None
    reason_code: str


@dataclass(frozen=True)
class TemporalObservabilityResult:
    classification: EvidenceClassification
    pre_boundary: date
    post_boundary: date
    pre_commit: CommitState | None
    post_commit: CommitState | None
    reason_code: str


def shift_utc_calendar_months(value: datetime, months: int) -> datetime:
    """Shift an aware timestamp in UTC, clamping invalid month-end days."""
    if value.tzinfo is None:
        raise ValueError("Calendar-month arithmetic requires a timezone-aware datetime")
    utc_value = value.astimezone(UTC)
    absolute_month = utc_value.year * 12 + (utc_value.month - 1) + months
    year, zero_based_month = divmod(absolute_month, 12)
    month = zero_based_month + 1
    day = min(utc_value.day, calendar.monthrange(year, month)[1])
    return utc_value.replace(year=year, month=month, day=day)


def find_introduction_proxy(
    history: FirstParentHistory,
    qualifies: Callable[[CommitState], bool | None],
) -> IntroductionProxyResult:
    """Find the first qualifying complete-tree state on the first-parent sequence.

    ``None`` represents unresolved invocation evidence. An unresolved state before
    a candidate positive prevents a defensible earliest-proxy classification.
    """
    if not history.complete:
        return IntroductionProxyResult(
            EvidenceClassification.INDETERMINATE,
            None,
            "incomplete_first_parent_history",
        )
    unresolved_before_positive = False
    for state in history.states:
        decision = qualifies(state)
        if decision is None:
            unresolved_before_positive = True
            continue
        if decision:
            if unresolved_before_positive:
                return IntroductionProxyResult(
                    EvidenceClassification.INDETERMINATE,
                    None,
                    "unresolved_state_before_first_observed_signal",
                )
            return IntroductionProxyResult(
                EvidenceClassification.POSITIVE,
                state,
                "first_qualifying_first_parent_state",
            )
    if unresolved_before_positive:
        return IntroductionProxyResult(
            EvidenceClassification.INDETERMINATE,
            None,
            "unresolved_invocation_state",
        )
    return IntroductionProxyResult(
        EvidenceClassification.NEGATIVE,
        None,
        "complete_history_without_qualifying_signal",
    )


def assess_temporal_observability(
    history: FirstParentHistory,
    *,
    proxy_at: datetime,
    project_relevant_states: tuple[CommitState, ...],
    window_months: int,
    project_history_complete: bool = True,
) -> TemporalObservabilityResult:
    """Assess manifest-defined pre/post observability around a proxy."""
    if window_months <= 0:
        raise ValueError("window_months must be positive")
    pre_boundary = shift_utc_calendar_months(proxy_at, -window_months).date()
    post_boundary = shift_utc_calendar_months(proxy_at, window_months).date()
    if not history.complete or not project_history_complete:
        return TemporalObservabilityResult(
            EvidenceClassification.INDETERMINATE,
            pre_boundary,
            post_boundary,
            None,
            None,
            "incomplete_project_or_first_parent_history",
        )
    pre_states = tuple(
        state for state in project_relevant_states if state.committer_at.date() <= pre_boundary
    )
    post_states = tuple(
        state for state in project_relevant_states if state.committer_at.date() >= post_boundary
    )
    pre_commit = pre_states[-1] if pre_states else None
    post_commit = post_states[0] if post_states else None
    classification = (
        EvidenceClassification.POSITIVE
        if pre_commit is not None and post_commit is not None
        else EvidenceClassification.NEGATIVE
    )
    reason = (
        "project_manifest_observed_on_both_calendar_boundaries"
        if classification is EvidenceClassification.POSITIVE
        else "one_or_both_project_observation_boundaries_absent"
    )
    return TemporalObservabilityResult(
        classification,
        pre_boundary,
        post_boundary,
        pre_commit,
        post_commit,
        reason,
    )
