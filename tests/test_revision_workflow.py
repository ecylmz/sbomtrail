from pathlib import Path

from sbomtrail.revision.invocation import Decision
from sbomtrail.revision.workflow import qualify_workflow_text

REGISTRY = Path("configs/revision_v1/generator_registry.yaml")


def test_workflow_parser_ignores_comments_and_non_executable_values() -> None:
    text = """
name: syft scan -o cyclonedx-json
# uses: anchore/sbom-action@v0
env:
  DOC: trivy cyclonedx
jobs:
  test:
    steps:
      - run: echo no-generation
"""
    result = qualify_workflow_text(text, REGISTRY)
    assert result.decision is Decision.NEGATIVE


def test_workflow_parser_qualifies_structural_action_and_cli() -> None:
    action = """
jobs:
  sbom:
    steps:
      - uses: anchore/sbom-action@v0
"""
    assert qualify_workflow_text(action, REGISTRY).decision is Decision.POSITIVE
    cli = """
jobs:
  sbom:
    defaults:
      run:
        shell: pwsh
    steps:
      - run: SBOM-TOOL-WIN-X64.EXE generate -b .
"""
    assert qualify_workflow_text(cli, REGISTRY).decision is Decision.POSITIVE


def test_workflow_parser_abstains_on_unresolved_local_or_reusable_call() -> None:
    local = """
jobs:
  sbom:
    steps:
      - uses: ./actions/sbom
"""
    result = qualify_workflow_text(local, REGISTRY)
    assert result.decision is Decision.INDETERMINATE
    reusable = """
jobs:
  call:
    uses: org/shared/.github/workflows/sbom.yml@v1
"""
    assert qualify_workflow_text(reusable, REGISTRY).decision is Decision.INDETERMINATE


def test_unparseable_workflow_is_indeterminate() -> None:
    result = qualify_workflow_text("jobs: [", REGISTRY)
    assert result.decision is Decision.INDETERMINATE
