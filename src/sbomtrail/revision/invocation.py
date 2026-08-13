"""Deterministic qualification of direct SBOM-generator invocations.

This module deliberately handles only direct action and command leaves. Static
call-chain traversal is a separate layer: callers may count a chain only after
its terminal command has been qualified here.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml


class Decision(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class InvocationEvidence:
    decision: Decision
    generator_id: str | None
    invocation_class: str
    reason_code: str
    matched_value: str | None = None


def _load_registry(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("unsupported generator registry")
    return value


def _strip_action_ref(value: str) -> tuple[str, str] | None:
    value = value.strip()
    if value.startswith("./"):
        return None
    coordinate, separator, revision = value.partition("@")
    if not separator or not revision or "${{" in value:
        return None
    return coordinate.rstrip("/").lower(), revision


def qualify_action(uses: str, registry_path: Path) -> InvocationEvidence:
    """Classify one structurally executable ``uses`` value."""

    parsed = _strip_action_ref(uses)
    if parsed is None:
        return InvocationEvidence(
            Decision.INDETERMINATE,
            None,
            "direct_action",
            "DYNAMIC_LOCAL_OR_UNVERSIONED_ACTION_REFERENCE",
        )
    coordinate, _revision = parsed
    registry = _load_registry(registry_path)
    for generator in registry["generators"]:
        repositories = [item.lower() for item in generator.get("action_repositories", [])]
        for repository in repositories:
            if coordinate == repository:
                subpath = ""
            elif coordinate.startswith(f"{repository}/"):
                subpath = coordinate.removeprefix(f"{repository}/")
            else:
                continue
            excluded = {item.lower().strip("/") for item in generator.get("excluded_subpaths", [])}
            if subpath in excluded:
                return InvocationEvidence(
                    Decision.NEGATIVE,
                    generator["id"],
                    "direct_action",
                    "EXCLUDED_ACTION_SUBPATH",
                    uses,
                )
            allowed = {item.lower().strip("/") for item in generator.get("allowed_subpaths", [])}
            if subpath in allowed:
                return InvocationEvidence(
                    Decision.POSITIVE,
                    generator["id"],
                    "direct_action",
                    "QUALIFYING_ACTION_LEAF",
                    uses,
                )
            return InvocationEvidence(
                Decision.NEGATIVE,
                generator["id"],
                "direct_action",
                "UNREGISTERED_ACTION_SUBPATH",
                uses,
            )
    return InvocationEvidence(Decision.NEGATIVE, None, "direct_action", "UNREGISTERED_ACTION")


def _shell_commands(script: str, shell: str) -> list[list[str]]:
    """Tokenize literal command segments without executing or expanding them."""

    if "${{" in script or re.search(r"[`$]\(", script):
        raise ValueError("dynamic shell expression")
    separators = r"(?:\r?\n|&&|\|\||;)"
    segments = [item.strip() for item in re.split(separators, script) if item.strip()]
    posix = shell.lower() not in {"powershell", "pwsh", "cmd", "windows"}
    return [shlex.split(segment, posix=posix) for segment in segments]


def _normal(command: str, shell: str) -> str:
    return command if shell.lower() in {"bash", "sh", "zsh", "posix"} else command.lower()


def qualify_shell(script: str, shell: str, registry_path: Path) -> list[InvocationEvidence]:
    """Return decisions for direct registered generator commands in a run block."""

    try:
        commands = _shell_commands(script, shell)
    except (ValueError, TypeError):
        return [
            InvocationEvidence(
                Decision.INDETERMINATE,
                None,
                "direct_cli",
                "DYNAMIC_OR_UNPARSEABLE_COMMAND",
            )
        ]
    registry = _load_registry(registry_path)
    findings: list[InvocationEvidence] = []
    for tokens in commands:
        if not tokens:
            continue
        normalized = [_normal(token, shell) for token in tokens]
        for generator in registry["generators"]:
            executables = {_normal(item, shell) for item in generator.get("executables", [])}
            executable_indexes = [i for i, token in enumerate(normalized) if token in executables]
            for index in executable_indexes:
                tail = normalized[index + 1 :]
                excluded = {
                    _normal(item, shell) for item in generator.get("excluded_subcommands", [])
                }
                if excluded.intersection(tail[:1]):
                    findings.append(
                        InvocationEvidence(
                            Decision.NEGATIVE,
                            generator["id"],
                            "direct_cli",
                            "EXCLUDED_SUBCOMMAND",
                            " ".join(tokens),
                        )
                    )
                    continue
                subcommands = {
                    _normal(item, shell)
                    for item in generator.get("qualifying_subcommands", [])
                    if item != "implicit_scan"
                }
                if subcommands and not subcommands.intersection(tail):
                    continue
                formats = {
                    _normal(item, shell) for item in generator.get("required_output_formats", [])
                }
                if formats and not any(fmt in " ".join(tail) for fmt in formats):
                    continue
                findings.append(
                    InvocationEvidence(
                        Decision.POSITIVE,
                        generator["id"],
                        "direct_cli",
                        "QUALIFYING_CLI_LEAF",
                        " ".join(tokens),
                    )
                )
    if findings:
        return findings
    return [InvocationEvidence(Decision.NEGATIVE, None, "direct_cli", "NO_QUALIFYING_CLI_LEAF")]
