from __future__ import annotations

from pathlib import Path

import pytest

from sbomtrail.revision.indirect_workflow import (
    ExternalWorkflowSource,
    InvocationNodeKind,
    StaticWorkflowResolver,
    detect_checkout_resolution_requirements,
)
from sbomtrail.revision.invocation import Decision

REGISTRY = Path("configs/revision_v1/generator_registry.yaml")
METHODOLOGY = Path("configs/revision_v1/methodology.yaml")


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _resolver(**kwargs: object) -> StaticWorkflowResolver:
    return StaticWorkflowResolver(
        registry_path=REGISTRY,
        methodology_path=METHODOLOGY,
        **kwargs,  # type: ignore[arg-type]
    )


def test_resolves_local_reusable_package_and_script_chain(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".github/workflows/root.yml",
        "jobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n",
    )
    _write(
        tmp_path,
        ".github/workflows/reusable.yml",
        "jobs:\n  sbom:\n    steps:\n      - run: npm run make-sbom\n",
    )
    _write(
        tmp_path,
        "package.json",
        '{"scripts":{"make-sbom":"bash scripts/sbom.sh"}}\n',
    )
    _write(tmp_path, "scripts/sbom.sh", "syft scan . -o cyclonedx-json\n")

    result = _resolver().resolve(tmp_path, ".github/workflows/root.yml")

    assert result.decision is Decision.POSITIVE
    kinds = [node.kind for node in result.chains[0].nodes]
    assert kinds == [
        InvocationNodeKind.WORKFLOW,
        InvocationNodeKind.WORKFLOW,
        InvocationNodeKind.PACKAGE_SCRIPT,
        InvocationNodeKind.SHELL_SCRIPT,
    ]
    assert result.chains[0].leaf.generator_id == "anchore_syft"


def test_resolves_composite_action_and_make_recipe(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".github/workflows/root.yml",
        "jobs:\n  sbom:\n    steps:\n      - uses: ./actions/sbom\n",
    )
    _write(
        tmp_path,
        "actions/sbom/action.yml",
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: make sbom\n",
    )
    _write(tmp_path, "Makefile", "sbom:\n\tsyft scan . -o spdx-json\n")

    result = _resolver().resolve(tmp_path, ".github/workflows/root.yml")

    assert result.decision is Decision.POSITIVE
    assert [node.kind for node in result.chains[0].nodes][-2:] == [
        InvocationNodeKind.COMPOSITE_ACTION,
        InvocationNodeKind.MAKE_TARGET,
    ]


@pytest.mark.parametrize(
    ("command", "definition", "kind"),
    [
        ("just sbom", ("Justfile", "sbom:\n  cdxgen .\n"), InvocationNodeKind.JUST_TARGET),
        (
            "task sbom",
            ("Taskfile.yml", "tasks:\n  sbom:\n    cmds:\n      - cdxgen .\n"),
            InvocationNodeKind.TASK_TARGET,
        ),
    ],
)
def test_resolves_just_and_task_calls(
    tmp_path: Path,
    command: str,
    definition: tuple[str, str],
    kind: InvocationNodeKind,
) -> None:
    _write(
        tmp_path,
        ".github/workflows/root.yml",
        f"jobs:\n  sbom:\n    steps:\n      - run: {command}\n",
    )
    _write(tmp_path, *definition)

    result = _resolver().resolve(tmp_path, ".github/workflows/root.yml")

    assert result.decision is Decision.POSITIVE
    assert result.chains[0].nodes[-1].kind is kind


def test_cycle_path_escape_and_depth_limit_fail_closed(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".github/workflows/a.yml",
        "jobs:\n  call:\n    uses: ./.github/workflows/b.yml\n",
    )
    _write(
        tmp_path,
        ".github/workflows/b.yml",
        "jobs:\n  call:\n    uses: ./.github/workflows/a.yml\n",
    )
    cycle = _resolver().resolve(tmp_path, ".github/workflows/a.yml")
    assert cycle.decision is Decision.INDETERMINATE
    assert any(item.startswith("CYCLE:") for item in cycle.unresolved)

    _write(
        tmp_path,
        ".github/workflows/escape.yml",
        "jobs:\n  sbom:\n    steps:\n      - run: bash ../../outside.sh\n",
    )
    escape = _resolver().resolve(tmp_path, ".github/workflows/escape.yml")
    assert escape.decision is Decision.INDETERMINATE
    assert any("ESCAPE" in item for item in escape.unresolved)

    depth = _resolver(maximum_depth=1).resolve(tmp_path, ".github/workflows/a.yml")
    assert depth.decision is Decision.INDETERMINATE
    assert any(item.startswith("DEPTH_LIMIT:") for item in depth.unresolved)


def test_external_reusable_pins_literal_ref_and_requires_callback(tmp_path: Path) -> None:
    sha = "a" * 40
    _write(
        tmp_path,
        ".github/workflows/tag.yml",
        "jobs:\n  call:\n    uses: org/shared/.github/workflows/sbom.yml@v1\n",
    )
    tag = _resolver().resolve(tmp_path, ".github/workflows/tag.yml")
    assert tag.decision is Decision.INDETERMINATE
    assert any("CALLBACK_MISSING" in item for item in tag.unresolved)

    _write(
        tmp_path,
        ".github/workflows/sha.yml",
        f"jobs:\n  call:\n    uses: org/shared/.github/workflows/sbom.yml@{sha}\n",
    )
    missing_callback = _resolver().resolve(tmp_path, ".github/workflows/sha.yml")
    assert missing_callback.decision is Decision.INDETERMINATE
    assert any("CALLBACK_MISSING" in item for item in missing_callback.unresolved)

    external = tmp_path / "external"
    _write(
        external,
        ".github/workflows/sbom.yml",
        "jobs:\n  sbom:\n    steps:\n      - run: trivy fs . --format cyclonedx\n",
    )

    def load(repository: str, path: str, revision: str) -> ExternalWorkflowSource | None:
        assert (repository, path, revision) == (
            "org/shared",
            ".github/workflows/sbom.yml",
            sha,
        )
        return ExternalWorkflowSource(external, path, sha)

    resolved = _resolver(external_loader=load).resolve(tmp_path, ".github/workflows/sha.yml")
    assert resolved.decision is Decision.POSITIVE
    assert [node.kind for node in resolved.chains[0].nodes][-2:] == [
        InvocationNodeKind.EXTERNAL_WORKFLOW,
        InvocationNodeKind.WORKFLOW,
    ]

    def pin_tag(repository: str, path: str, revision: str) -> ExternalWorkflowSource | None:
        assert (repository, path, revision) == (
            "org/shared",
            ".github/workflows/sbom.yml",
            "v1",
        )
        return ExternalWorkflowSource(external, path, sha)

    tagged = _resolver(external_loader=pin_tag).resolve(tmp_path, ".github/workflows/tag.yml")
    assert tagged.decision is Decision.POSITIVE
    assert tagged.chains[0].nodes[-2].locator.endswith(f"@{sha}")


def test_unresolved_indirect_call_does_not_change_direct_positive_semantics(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".github/workflows/root.yml",
        """jobs:
  sbom:
    steps:
      - uses: ./missing/action
      - uses: anchore/sbom-action@v0
""",
    )
    result = _resolver().resolve(tmp_path, ".github/workflows/root.yml")
    assert result.decision is Decision.POSITIVE
    assert result.unresolved
    assert result.chains[0].leaf.reason_code == "QUALIFYING_ACTION_LEAF"


@pytest.mark.parametrize("command", ["make -C tools sbom", "bash -e scripts/sbom.sh"])
def test_unsupported_command_options_fail_closed(tmp_path: Path, command: str) -> None:
    _write(
        tmp_path,
        ".github/workflows/root.yml",
        f"jobs:\n  sbom:\n    steps:\n      - run: {command}\n",
    )
    result = _resolver().resolve(tmp_path, ".github/workflows/root.yml")
    assert result.decision is Decision.INDETERMINATE
    assert any("OPTIONS_UNSUPPORTED" in item for item in result.unresolved)


def test_requirement_detector_marks_dynamic_and_malformed_executable_syntax() -> None:
    requirements = detect_checkout_resolution_requirements(
        """jobs:
  dynamic:
    steps:
      - working-directory: ${{ matrix.path }}
        run: $GENERATOR --output bom.json
      - uses: {dynamic: action}
  malformed:
    uses: {dynamic: workflow}
"""
    )

    assert "DYNAMIC_WORKING_DIRECTORY:dynamic:0" in requirements
    assert "DYNAMIC_COMMAND:dynamic:0" in requirements
    assert "MALFORMED_ACTION_REFERENCE:dynamic:1" in requirements
    assert "MALFORMED_REUSABLE_WORKFLOW:malformed" in requirements
