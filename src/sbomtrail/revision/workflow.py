"""Structural GitHub Actions workflow qualification.

The parser evaluates executable ``jobs.*.steps`` nodes only. It never searches
raw YAML text, so comments, environment values, documentation, and job names
cannot become generation evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sbomtrail.revision.invocation import (
    Decision,
    InvocationEvidence,
    qualify_action,
    qualify_shell,
)


@dataclass(frozen=True)
class WorkflowDecision:
    decision: Decision
    reason_code: str
    evidence: tuple[InvocationEvidence, ...]
    unresolved_nodes: tuple[str, ...]


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _workflow_shell(workflow: dict[str, Any], job: dict[str, Any], step: dict[str, Any]) -> str:
    explicit = step.get("shell")
    if isinstance(explicit, str) and explicit:
        return explicit.split()[0]
    for container in (job, workflow):
        defaults = _mapping(container.get("defaults"))
        run = _mapping(defaults.get("run"))
        shell = run.get("shell")
        if isinstance(shell, str) and shell:
            return shell.split()[0]
    return "bash"


def qualify_workflow_text(text: str, registry_path: Path) -> WorkflowDecision:
    """Classify direct executable generator leaves in one workflow revision."""

    try:
        loaded = yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        return WorkflowDecision(
            Decision.INDETERMINATE,
            "WORKFLOW_YAML_UNPARSEABLE",
            (),
            ("workflow",),
        )
    if not isinstance(loaded, dict):
        return WorkflowDecision(
            Decision.INDETERMINATE,
            "WORKFLOW_ROOT_NOT_MAPPING",
            (),
            ("workflow",),
        )
    jobs = loaded.get("jobs")
    if not isinstance(jobs, dict):
        return WorkflowDecision(Decision.NEGATIVE, "NO_EXECUTABLE_JOBS", (), ())

    evidence: list[InvocationEvidence] = []
    unresolved: list[str] = []
    for job_id in sorted(jobs):
        job = jobs[job_id]
        if not isinstance(job, dict):
            unresolved.append(f"jobs.{job_id}")
            continue
        reusable = job.get("uses")
        if isinstance(reusable, str):
            unresolved.append(f"jobs.{job_id}.uses:{reusable}")
        steps = job.get("steps", [])
        if not isinstance(steps, list):
            unresolved.append(f"jobs.{job_id}.steps")
            continue
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                unresolved.append(f"jobs.{job_id}.steps[{index}]")
                continue
            uses = step.get("uses")
            if isinstance(uses, str):
                if uses.startswith("./"):
                    unresolved.append(f"jobs.{job_id}.steps[{index}].uses:{uses}")
                else:
                    evidence.append(qualify_action(uses, registry_path))
            run = step.get("run")
            if isinstance(run, str):
                evidence.extend(
                    qualify_shell(run, _workflow_shell(loaded, job, step), registry_path)
                )

    if any(row.decision is Decision.POSITIVE for row in evidence):
        return WorkflowDecision(
            Decision.POSITIVE,
            "QUALIFYING_DIRECT_GENERATOR_LEAF",
            tuple(evidence),
            tuple(unresolved),
        )
    if unresolved or any(row.decision is Decision.INDETERMINATE for row in evidence):
        return WorkflowDecision(
            Decision.INDETERMINATE,
            "UNRESOLVED_EXECUTABLE_INVOCATION",
            tuple(evidence),
            tuple(unresolved),
        )
    return WorkflowDecision(
        Decision.NEGATIVE,
        "COMPLETE_DIRECT_WORKFLOW_WITHOUT_GENERATOR_LEAF",
        tuple(evidence),
        (),
    )
