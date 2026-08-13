"""Config-driven static resolution of indirect workflow invocation chains.

This layer does not change direct generator semantics in :mod:`invocation`.
It follows only literal, supported calls inside a pinned checkout. Dynamic,
escaping, unavailable, cyclic, or explicitly depth-limited chains abstain.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, cast

import yaml

from sbomtrail.config import load_yaml_mapping
from sbomtrail.revision.invocation import (
    Decision,
    InvocationEvidence,
    qualify_action,
    qualify_shell,
)

_EXACT_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_MAKE_TARGET = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)\s*:(?![=])")
_JUST_TARGET = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)\s*:")


class InvocationNodeKind(StrEnum):
    WORKFLOW = "workflow"
    COMPOSITE_ACTION = "composite_action"
    SHELL_SCRIPT = "shell_script"
    PACKAGE_SCRIPT = "package_script"
    MAKE_TARGET = "make_target"
    JUST_TARGET = "just_target"
    TASK_TARGET = "task_target"
    EXTERNAL_WORKFLOW = "external_workflow"
    EXTERNAL_ACTION = "external_action"


@dataclass(frozen=True)
class InvocationNode:
    kind: InvocationNodeKind
    locator: str


@dataclass(frozen=True)
class InvocationChain:
    nodes: tuple[InvocationNode, ...]
    leaf: InvocationEvidence


@dataclass(frozen=True)
class IndirectWorkflowDecision:
    decision: Decision
    reason_code: str
    chains: tuple[InvocationChain, ...]
    unresolved: tuple[str, ...]
    visited_nodes: int


@dataclass(frozen=True)
class ExternalWorkflowSource:
    checkout: Path
    workflow_path: str
    pinned_sha: str


ExternalWorkflowLoader = Callable[[str, str, str], ExternalWorkflowSource | None]


@dataclass(frozen=True)
class ResolutionContract:
    supported_calls: frozenset[str]
    fixed_depth_cap: int | None


@dataclass
class _ResolutionState:
    chains: list[InvocationChain]
    unresolved: list[str]
    visited: set[tuple[str, str, str]]


def load_resolution_contract(methodology_path: Path) -> ResolutionContract:
    """Load only the frozen static-resolution portion of methodology config."""
    config = load_yaml_mapping(methodology_path)
    workflow = _mapping(config.get("workflow_construct"))
    static = _mapping(workflow.get("static_resolution"))
    supported_raw = static.get("supported_local_calls")
    if not isinstance(supported_raw, list) or not all(
        isinstance(item, str) for item in supported_raw
    ):
        raise ValueError("supported_local_calls must be a string list")
    cap_raw = static.get("fixed_depth_cap")
    if cap_raw == "none" or cap_raw is None:
        cap = None
    elif isinstance(cap_raw, int) and not isinstance(cap_raw, bool) and cap_raw > 0:
        cap = cap_raw
    else:
        raise ValueError("fixed_depth_cap must be 'none' or a positive integer")
    return ResolutionContract(frozenset(supported_raw), cap)


def _mapping(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _checkout_key(checkout: Path) -> str:
    return str(checkout.resolve())


def _safe_path(checkout: Path, raw_path: str, *, base: str = "") -> Path | None:
    if "${{" in raw_path or "\x00" in raw_path:
        return None
    posix = PurePosixPath(raw_path)
    if posix.is_absolute():
        return None
    candidate = (checkout / base / Path(*posix.parts)).resolve()
    try:
        candidate.relative_to(checkout.resolve())
    except ValueError:
        return None
    return candidate


def _relative_locator(checkout: Path, path: Path) -> str:
    return path.resolve().relative_to(checkout.resolve()).as_posix()


def _yaml(path: Path) -> dict[str, Any] | None:
    try:
        loaded = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    return _mapping(loaded) if isinstance(loaded, dict) else None


def _shell_segments(script: str, shell: str) -> list[list[str]] | None:
    if "${{" in script or re.search(r"[`$]\(", script):
        return None
    posix = shell.lower() not in {"powershell", "pwsh", "cmd", "windows"}
    try:
        return [
            shlex.split(segment.strip(), posix=posix)
            for segment in re.split(r"(?:\r?\n|&&|\|\||;)", script)
            if segment.strip()
        ]
    except ValueError:
        return None


def _workflow_shell(
    workflow: Mapping[str, Any], job: Mapping[str, Any], step: Mapping[str, Any]
) -> str:
    explicit = step.get("shell")
    if isinstance(explicit, str) and explicit:
        return explicit.split()[0]
    for container in (job, workflow):
        shell = _mapping(_mapping(container.get("defaults")).get("run")).get("shell")
        if isinstance(shell, str) and shell:
            return shell.split()[0]
    return "bash"


def _workflow_directory(
    workflow: Mapping[str, Any], job: Mapping[str, Any], step: Mapping[str, Any]
) -> str | None:
    for container in (
        step,
        _mapping(job.get("defaults")).get("run"),
        _mapping(workflow.get("defaults")).get("run"),
    ):
        directory = _mapping(container).get("working-directory")
        if isinstance(directory, str):
            return directory
    return ""


def detect_checkout_resolution_requirements(text: str) -> tuple[str, ...]:
    """Report executable nodes that require pinned-checkout static resolution.

    Population measurement over a bare partial clone uses this function to
    abstain rather than claim that an absent direct leaf is a complete negative.
    It deliberately does not classify or execute the referenced content.
    """
    try:
        loaded = yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        return ("WORKFLOW_YAML_UNPARSEABLE",)
    workflow = _mapping(loaded)
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return ()
    requirements: list[str] = []
    for job_id in sorted(jobs):
        job = _mapping(jobs[job_id])
        reusable = job.get("uses")
        if isinstance(reusable, str):
            requirements.append(f"REUSABLE_WORKFLOW:{job_id}:{reusable}")
        elif "uses" in job:
            requirements.append(f"MALFORMED_REUSABLE_WORKFLOW:{job_id}")
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for index, raw_step in enumerate(steps):
            step = _mapping(raw_step)
            uses = step.get("uses")
            if isinstance(uses, str) and uses.startswith("./"):
                requirements.append(f"LOCAL_COMPOSITE_ACTION:{job_id}:{index}:{uses}")
            elif "uses" in step and not isinstance(uses, str):
                requirements.append(f"MALFORMED_ACTION_REFERENCE:{job_id}:{index}")
            run = step.get("run")
            directory = _workflow_directory(workflow, job, step)
            if directory is None or "${{" in directory or "\x00" in directory:
                requirements.append(f"DYNAMIC_WORKING_DIRECTORY:{job_id}:{index}")
            if not isinstance(run, str):
                if "run" in step:
                    requirements.append(f"MALFORMED_RUN:{job_id}:{index}")
                continue
            shell = _workflow_shell(workflow, job, step)
            segments = _shell_segments(run, shell)
            if segments is None:
                requirements.append(f"DYNAMIC_SHELL:{job_id}:{index}")
                continue
            for tokens in segments:
                if not tokens:
                    continue
                command = tokens[0].lower()
                if re.search(r"(?:\$|%[^%]+%)", tokens[0]):
                    requirements.append(f"DYNAMIC_COMMAND:{job_id}:{index}")
                    continue
                literal_script = tokens[0].startswith("./")
                interpreter_script = (
                    command
                    in {
                        "bash",
                        "sh",
                        "zsh",
                        "pwsh",
                        "powershell",
                    }
                    and len(tokens) > 1
                )
                task_call = command in {
                    "npm",
                    "pnpm",
                    "yarn",
                    "make",
                    "gmake",
                    "just",
                    "task",
                    "go-task",
                }
                if literal_script or interpreter_script or task_call:
                    requirements.append(f"PROJECT_CALL:{job_id}:{index}:{' '.join(tokens)}")
    return tuple(sorted(set(requirements)))


class StaticWorkflowResolver:
    """Resolve literal indirect calls at an already pinned checkout."""

    def __init__(
        self,
        *,
        registry_path: Path,
        methodology_path: Path,
        external_loader: ExternalWorkflowLoader | None = None,
        maximum_depth: int | None = None,
    ) -> None:
        self.registry_path = registry_path.resolve()
        self.contract = load_resolution_contract(methodology_path)
        self.external_loader = external_loader
        self.maximum_depth = (
            maximum_depth if maximum_depth is not None else self.contract.fixed_depth_cap
        )
        if self.maximum_depth is not None and self.maximum_depth <= 0:
            raise ValueError("maximum_depth must be positive or None")

    def resolve(self, checkout: Path, workflow_path: str) -> IndirectWorkflowDecision:
        checkout = checkout.resolve()
        state = _ResolutionState([], [], set())
        self._resolve_workflow(
            checkout,
            workflow_path,
            (InvocationNode(InvocationNodeKind.WORKFLOW, workflow_path),),
            state,
        )
        if state.chains:
            return IndirectWorkflowDecision(
                Decision.POSITIVE,
                "QUALIFYING_STATIC_INVOCATION_CHAIN",
                tuple(state.chains),
                tuple(sorted(set(state.unresolved))),
                len(state.visited),
            )
        if state.unresolved:
            return IndirectWorkflowDecision(
                Decision.INDETERMINATE,
                "UNRESOLVED_STATIC_INVOCATION_CHAIN",
                (),
                tuple(sorted(set(state.unresolved))),
                len(state.visited),
            )
        return IndirectWorkflowDecision(
            Decision.NEGATIVE,
            "COMPLETE_STATIC_GRAPH_WITHOUT_GENERATOR_LEAF",
            (),
            (),
            len(state.visited),
        )

    def resolve_composite(self, checkout: Path, action_path: str) -> IndirectWorkflowDecision:
        """Resolve one pinned root or nested composite-action definition."""
        checkout = checkout.resolve()
        state = _ResolutionState([], [], set())
        node = InvocationNode(InvocationNodeKind.COMPOSITE_ACTION, action_path)
        self._resolve_composite(checkout, action_path, (node,), state)
        if state.chains:
            return IndirectWorkflowDecision(
                Decision.POSITIVE,
                "QUALIFYING_COMPOSITE_INVOCATION_CHAIN",
                tuple(state.chains),
                tuple(sorted(set(state.unresolved))),
                len(state.visited),
            )
        if state.unresolved:
            return IndirectWorkflowDecision(
                Decision.INDETERMINATE,
                "UNRESOLVED_COMPOSITE_INVOCATION_CHAIN",
                (),
                tuple(sorted(set(state.unresolved))),
                len(state.visited),
            )
        return IndirectWorkflowDecision(
            Decision.NEGATIVE,
            "COMPLETE_COMPOSITE_GRAPH_WITHOUT_GENERATOR_LEAF",
            (),
            (),
            len(state.visited),
        )

    def _enter(
        self,
        checkout: Path,
        node: InvocationNode,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> bool:
        if self.maximum_depth is not None and len(chain) > self.maximum_depth:
            state.unresolved.append(f"DEPTH_LIMIT:{node.kind.value}:{node.locator}")
            return False
        key = (_checkout_key(checkout), node.kind.value, node.locator)
        if any(prior.kind is node.kind and prior.locator == node.locator for prior in chain[:-1]):
            state.unresolved.append(f"CYCLE:{node.kind.value}:{node.locator}")
            return False
        if key in state.visited:
            return False
        state.visited.add(key)
        return True

    def _resolve_workflow(
        self,
        checkout: Path,
        workflow_path: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        node = chain[-1]
        if not self._enter(checkout, node, chain, state):
            return
        path = _safe_path(checkout, workflow_path)
        if path is None or not path.is_file():
            state.unresolved.append(f"WORKFLOW_PATH_UNAVAILABLE:{workflow_path}")
            return
        workflow = _yaml(path)
        if workflow is None:
            state.unresolved.append(f"WORKFLOW_UNPARSEABLE:{workflow_path}")
            return
        jobs = workflow.get("jobs")
        if not isinstance(jobs, dict):
            return
        for job_id in sorted(jobs):
            job = _mapping(jobs[job_id])
            reusable = job.get("uses")
            if isinstance(reusable, str):
                self._resolve_uses(checkout, reusable, chain, state, reusable_workflow=True)
            steps = job.get("steps")
            if not isinstance(steps, list):
                continue
            for index, raw_step in enumerate(steps):
                step = _mapping(raw_step)
                uses = step.get("uses")
                if isinstance(uses, str):
                    self._resolve_uses(checkout, uses, chain, state, reusable_workflow=False)
                run = step.get("run")
                if isinstance(run, str):
                    shell = _workflow_shell(workflow, job, step)
                    directory = _workflow_directory(workflow, job, step)
                    if directory is None:
                        state.unresolved.append(f"DYNAMIC_WORKING_DIRECTORY:{job_id}:{index}")
                    else:
                        self._resolve_shell(checkout, run, shell, directory, chain, state)

    def _resolve_uses(
        self,
        checkout: Path,
        uses: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
        *,
        reusable_workflow: bool,
    ) -> None:
        if uses.startswith("./"):
            local_path = uses[2:]
            if reusable_workflow:
                if "local_reusable_workflow" not in self.contract.supported_calls:
                    state.unresolved.append(f"UNSUPPORTED_LOCAL_REUSABLE:{uses}")
                    return
                node = InvocationNode(InvocationNodeKind.WORKFLOW, local_path)
                self._resolve_workflow(checkout, local_path, (*chain, node), state)
            else:
                if "local_composite_action" not in self.contract.supported_calls:
                    state.unresolved.append(f"UNSUPPORTED_LOCAL_ACTION:{uses}")
                    return
                action_directory = _safe_path(checkout, local_path)
                if action_directory is None:
                    state.unresolved.append(f"LOCAL_ACTION_PATH_ESCAPE:{uses}")
                    return
                action_file = next(
                    (
                        candidate
                        for candidate in (
                            action_directory / "action.yml",
                            action_directory / "action.yaml",
                        )
                        if candidate.is_file()
                    ),
                    None,
                )
                if action_file is None:
                    state.unresolved.append(f"LOCAL_ACTION_UNAVAILABLE:{uses}")
                    return
                locator = _relative_locator(checkout, action_file)
                node = InvocationNode(InvocationNodeKind.COMPOSITE_ACTION, locator)
                self._resolve_composite(checkout, locator, (*chain, node), state)
            return
        if reusable_workflow:
            self._resolve_external_workflow(uses, chain, state)
            return
        evidence = qualify_action(uses, self.registry_path)
        if evidence.decision is Decision.POSITIVE:
            state.chains.append(InvocationChain(chain, evidence))
        elif evidence.decision is Decision.INDETERMINATE:
            state.unresolved.append(f"ACTION_REFERENCE:{uses}")
        else:
            self._resolve_external_composite(uses, chain, state)

    def _resolve_external_composite(
        self,
        uses: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        """Resolve an otherwise-unknown external action as pinned composite content.

        Known direct generator actions remain governed by ``qualify_action``.  An
        arbitrary external action is never assumed to be composite: the external
        loader must return an exact-SHA checkout and that checkout must contain a
        qualifying ``action.yml`` or ``action.yaml`` at the requested directory.
        """
        coordinate, separator, revision = uses.rpartition("@")
        parts = coordinate.split("/")
        if not separator or len(parts) < 2 or any(not part for part in parts):
            state.unresolved.append(f"EXTERNAL_ACTION_INVALID:{uses}")
            return
        if "${{" in revision or not revision.strip():
            state.unresolved.append(f"EXTERNAL_ACTION_DYNAMIC_REF:{uses}")
            return
        if self.external_loader is None:
            state.unresolved.append(f"EXTERNAL_ACTION_CALLBACK_MISSING:{uses}")
            return
        repository = "/".join(parts[:2])
        action_directory = "/".join(parts[2:])
        source = self.external_loader(repository, action_directory, revision)
        if source is None or not _EXACT_SHA.fullmatch(source.pinned_sha):
            state.unresolved.append(f"EXTERNAL_ACTION_UNAVAILABLE:{uses}")
            return
        if _EXACT_SHA.fullmatch(revision) and source.pinned_sha.lower() != revision.lower():
            state.unresolved.append(f"EXTERNAL_ACTION_SHA_MISMATCH:{uses}")
            return
        directory = _safe_path(source.checkout.resolve(), source.workflow_path)
        if directory is None:
            state.unresolved.append(f"EXTERNAL_ACTION_PATH_ESCAPE:{uses}")
            return
        action_file = next(
            (
                candidate
                for candidate in (directory / "action.yml", directory / "action.yaml")
                if candidate.is_file()
            ),
            None,
        )
        if action_file is None:
            state.unresolved.append(f"EXTERNAL_ACTION_DEFINITION_UNAVAILABLE:{uses}")
            return
        artifact = f"/{source.workflow_path}" if source.workflow_path else ""
        locator = f"{repository}{artifact}@{source.pinned_sha.lower()}"
        node = InvocationNode(InvocationNodeKind.EXTERNAL_ACTION, locator)
        external_chain = (*chain, node)
        if not self._enter(source.checkout.resolve(), node, external_chain, state):
            return
        composite_locator = _relative_locator(source.checkout.resolve(), action_file)
        composite_node = InvocationNode(InvocationNodeKind.COMPOSITE_ACTION, composite_locator)
        self._resolve_composite(
            source.checkout.resolve(),
            composite_locator,
            (*external_chain, composite_node),
            state,
        )

    def _resolve_external_workflow(
        self,
        uses: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        coordinate, separator, revision = uses.rpartition("@")
        parts = coordinate.split("/")
        if not separator or len(parts) < 4 or parts[2] != ".github" or parts[3] != "workflows":
            state.unresolved.append(f"EXTERNAL_WORKFLOW_INVALID:{uses}")
            return
        if "${{" in revision or not revision.strip():
            state.unresolved.append(f"EXTERNAL_WORKFLOW_DYNAMIC_REF:{uses}")
            return
        if self.external_loader is None:
            state.unresolved.append(f"EXTERNAL_WORKFLOW_CALLBACK_MISSING:{uses}")
            return
        repository = "/".join(parts[:2])
        workflow_path = "/".join(parts[2:])
        source = self.external_loader(repository, workflow_path, revision)
        if source is None or not _EXACT_SHA.fullmatch(source.pinned_sha):
            state.unresolved.append(f"EXTERNAL_WORKFLOW_UNAVAILABLE:{uses}")
            return
        if _EXACT_SHA.fullmatch(revision) and source.pinned_sha.lower() != revision.lower():
            state.unresolved.append(f"EXTERNAL_WORKFLOW_SHA_MISMATCH:{uses}")
            return
        locator = f"{repository}/{workflow_path}@{source.pinned_sha.lower()}"
        node = InvocationNode(InvocationNodeKind.EXTERNAL_WORKFLOW, locator)
        external_chain = (*chain, node)
        if not self._enter(source.checkout.resolve(), node, external_chain, state):
            return
        # The external node identifies provenance; the workflow node performs parsing.
        workflow_node = InvocationNode(InvocationNodeKind.WORKFLOW, source.workflow_path)
        self._resolve_workflow(
            source.checkout.resolve(), source.workflow_path, (*external_chain, workflow_node), state
        )

    def _resolve_composite(
        self,
        checkout: Path,
        action_path: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        node = chain[-1]
        if not self._enter(checkout, node, chain, state):
            return
        path = _safe_path(checkout, action_path)
        action = _yaml(path) if path is not None else None
        runs = _mapping(action.get("runs")) if action else {}
        if runs.get("using") != "composite" or not isinstance(runs.get("steps"), list):
            state.unresolved.append(f"LOCAL_ACTION_NOT_COMPOSITE:{action_path}")
            return
        for raw_step in runs["steps"]:
            step = _mapping(raw_step)
            uses = step.get("uses")
            if isinstance(uses, str):
                self._resolve_uses(checkout, uses, chain, state, reusable_workflow=False)
            run = step.get("run")
            shell = step.get("shell")
            if isinstance(run, str):
                if not isinstance(shell, str) or not shell:
                    state.unresolved.append(f"COMPOSITE_SHELL_UNRESOLVED:{action_path}")
                    continue
                directory = step.get("working-directory", "")
                if not isinstance(directory, str):
                    state.unresolved.append(f"COMPOSITE_WORKING_DIRECTORY:{action_path}")
                    continue
                self._resolve_shell(checkout, run, shell.split()[0], directory, chain, state)

    def _resolve_shell(
        self,
        checkout: Path,
        script: str,
        shell: str,
        working_directory: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        direct = qualify_shell(script, shell, self.registry_path)
        for evidence in direct:
            if evidence.decision is Decision.POSITIVE:
                state.chains.append(InvocationChain(chain, evidence))
        segments = _shell_segments(script, shell)
        if segments is None:
            if not any(item.decision is Decision.POSITIVE for item in direct):
                state.unresolved.append("DYNAMIC_OR_UNPARSEABLE_SHELL")
            return
        base = _safe_path(checkout, working_directory)
        if base is None:
            state.unresolved.append(f"WORKING_DIRECTORY_ESCAPE:{working_directory}")
            return
        base_relative = _relative_locator(checkout, base)
        for tokens in segments:
            if not tokens:
                continue
            self._resolve_command(checkout, tokens, shell, base_relative, chain, state)

    def _resolve_command(
        self,
        checkout: Path,
        tokens: list[str],
        shell: str,
        base: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        command = tokens[0]
        lowered = command.lower()
        script_path: str | None = None
        if lowered in {"bash", "sh", "zsh"} and len(tokens) > 1:
            if tokens[1].startswith("-"):
                state.unresolved.append(
                    f"SCRIPT_INTERPRETER_OPTIONS_UNSUPPORTED:{' '.join(tokens)}"
                )
                return
            script_path = tokens[1]
        elif lowered in {"pwsh", "powershell"} and len(tokens) > 1:
            tail = tokens[1:]
            lowered_tail = [item.lower() for item in tail]
            if "-file" in lowered_tail and lowered_tail.index("-file") + 1 < len(tail):
                script_path = tail[lowered_tail.index("-file") + 1]
            elif tail[0].startswith("-"):
                state.unresolved.append(
                    f"SCRIPT_INTERPRETER_OPTIONS_UNSUPPORTED:{' '.join(tokens)}"
                )
                return
            else:
                script_path = tail[0]
        elif command.startswith("./"):
            script_path = command
        if script_path is not None:
            if not {
                "literal_relative_executable",
                "bash_or_sh_script",
                "powershell_script",
            }.intersection(self.contract.supported_calls):
                state.unresolved.append(f"UNSUPPORTED_SCRIPT_CALL:{script_path}")
                return
            path = _safe_path(checkout, script_path, base=base)
            if path is None or not path.is_file():
                state.unresolved.append(f"SCRIPT_PATH_UNAVAILABLE_OR_ESCAPE:{script_path}")
                return
            locator = _relative_locator(checkout, path)
            node = InvocationNode(InvocationNodeKind.SHELL_SCRIPT, locator)
            nested_chain = (*chain, node)
            if not self._enter(checkout, node, nested_chain, state):
                return
            try:
                nested = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                state.unresolved.append(f"SCRIPT_UNREADABLE:{locator}")
                return
            self._resolve_shell(
                checkout,
                nested,
                shell,
                _relative_locator(checkout, path.parent),
                nested_chain,
                state,
            )
            return
        if lowered in {"npm", "pnpm", "yarn"}:
            target = self._package_target(tokens)
            if target is not None:
                self._resolve_package_script(checkout, base, target, chain, state)
            return
        if lowered in {"make", "gmake"} and len(tokens) > 1:
            if any(item.startswith("-") for item in tokens[1:]):
                state.unresolved.append(f"MAKE_OPTIONS_UNSUPPORTED:{' '.join(tokens)}")
                return
            targets = [item for item in tokens[1:] if not item.startswith("-") and "=" not in item]
            if not targets:
                state.unresolved.append(f"MAKE_TARGET_UNRESOLVED:{' '.join(tokens)}")
                return
            for target in targets:
                self._resolve_recipe(
                    checkout,
                    base,
                    "Makefile",
                    target,
                    InvocationNodeKind.MAKE_TARGET,
                    shell,
                    chain,
                    state,
                )
            return
        if lowered == "just" and len(tokens) > 1:
            if any(item.startswith("-") for item in tokens[1:]):
                state.unresolved.append(f"JUST_OPTIONS_UNSUPPORTED:{' '.join(tokens)}")
                return
            self._resolve_recipe(
                checkout,
                base,
                "Justfile",
                tokens[1],
                InvocationNodeKind.JUST_TARGET,
                shell,
                chain,
                state,
            )
            return
        if lowered in {"task", "go-task"} and len(tokens) > 1:
            if any(item.startswith("-") for item in tokens[1:]):
                state.unresolved.append(f"TASK_OPTIONS_UNSUPPORTED:{' '.join(tokens)}")
                return
            self._resolve_task(checkout, base, tokens[1], shell, chain, state)

    @staticmethod
    def _package_target(tokens: list[str]) -> str | None:
        if len(tokens) < 2:
            return None
        if tokens[0].lower() in {"npm", "pnpm"}:
            return tokens[2] if len(tokens) > 2 and tokens[1] in {"run", "run-script"} else None
        if tokens[0].lower() == "yarn":
            return tokens[2] if len(tokens) > 2 and tokens[1] == "run" else tokens[1]
        return None

    def _resolve_package_script(
        self,
        checkout: Path,
        base: str,
        target: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        if "npm_pnpm_or_yarn_script" not in self.contract.supported_calls:
            state.unresolved.append(f"UNSUPPORTED_PACKAGE_SCRIPT:{target}")
            return
        path = _safe_path(checkout, "package.json", base=base)
        try:
            package = json.loads(path.read_text(encoding="utf-8")) if path is not None else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            package = None
        scripts = package.get("scripts") if isinstance(package, dict) else None
        command = scripts.get(target) if isinstance(scripts, dict) else None
        locator = f"{base or '.'}/package.json#{target}"
        if not isinstance(command, str):
            state.unresolved.append(f"PACKAGE_SCRIPT_UNAVAILABLE:{locator}")
            return
        node = InvocationNode(InvocationNodeKind.PACKAGE_SCRIPT, locator)
        nested_chain = (*chain, node)
        if self._enter(checkout, node, nested_chain, state):
            self._resolve_shell(checkout, command, "bash", base, nested_chain, state)

    def _resolve_recipe(
        self,
        checkout: Path,
        base: str,
        filename: str,
        target: str,
        kind: InvocationNodeKind,
        shell: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        required = "make_target" if kind is InvocationNodeKind.MAKE_TARGET else "just_target"
        if required not in self.contract.supported_calls:
            state.unresolved.append(f"UNSUPPORTED_RECIPE:{filename}#{target}")
            return
        path = _safe_path(checkout, filename, base=base)
        if path is None or not path.is_file():
            state.unresolved.append(f"RECIPE_FILE_UNAVAILABLE:{base}/{filename}")
            return
        parser = _MAKE_TARGET if kind is InvocationNodeKind.MAKE_TARGET else _JUST_TARGET
        recipe = _extract_recipe(
            path, target, parser, tab_only=kind is InvocationNodeKind.MAKE_TARGET
        )
        locator = f"{_relative_locator(checkout, path)}#{target}"
        if recipe is None:
            state.unresolved.append(f"RECIPE_TARGET_UNAVAILABLE:{locator}")
            return
        node = InvocationNode(kind, locator)
        nested_chain = (*chain, node)
        if self._enter(checkout, node, nested_chain, state):
            self._resolve_shell(checkout, recipe, shell, base, nested_chain, state)

    def _resolve_task(
        self,
        checkout: Path,
        base: str,
        target: str,
        shell: str,
        chain: tuple[InvocationNode, ...],
        state: _ResolutionState,
    ) -> None:
        if "go_task_target" not in self.contract.supported_calls:
            state.unresolved.append(f"UNSUPPORTED_TASK:{target}")
            return
        path = next(
            (
                candidate
                for name in ("Taskfile.yml", "Taskfile.yaml")
                if (candidate := _safe_path(checkout, name, base=base)) is not None
                and candidate.is_file()
            ),
            None,
        )
        taskfile = _yaml(path) if path is not None else None
        task = _mapping(_mapping(taskfile.get("tasks")).get(target)) if taskfile else {}
        commands = task.get("cmds")
        if isinstance(commands, list):
            scripts = [item for item in commands if isinstance(item, str)]
            complete = len(scripts) == len(commands)
        elif isinstance(task.get("cmd"), str):
            scripts = [task["cmd"]]
            complete = True
        else:
            scripts, complete = [], False
        locator = f"{_relative_locator(checkout, path) if path else 'Taskfile'}#{target}"
        if not complete or not scripts:
            state.unresolved.append(f"TASK_TARGET_UNAVAILABLE_OR_DYNAMIC:{locator}")
            return
        node = InvocationNode(InvocationNodeKind.TASK_TARGET, locator)
        nested_chain = (*chain, node)
        if not self._enter(checkout, node, nested_chain, state):
            return
        for script in scripts:
            self._resolve_shell(checkout, script, shell, base, nested_chain, state)


def _extract_recipe(
    path: Path,
    target: str,
    pattern: re.Pattern[str],
    *,
    tab_only: bool,
) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    commands: list[str] = []
    in_target = False
    for line in lines:
        match = pattern.match(line)
        if match:
            if in_target:
                break
            in_target = match.group("name") == target
            continue
        if not in_target:
            continue
        if tab_only:
            if line.startswith("\t"):
                commands.append(line[1:])
            elif line.strip() and not line.startswith("#"):
                break
        else:
            if line.startswith((" ", "\t")):
                commands.append(line.strip())
            elif line.strip() and not line.startswith("#"):
                break
    return "\n".join(commands) if commands else None
