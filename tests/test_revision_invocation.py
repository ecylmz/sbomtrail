from pathlib import Path

from sbomtrail.revision.invocation import Decision, qualify_action, qualify_shell

REGISTRY = Path("configs/revision_v1/generator_registry.yaml")


def test_action_matching_excludes_installation_subaction() -> None:
    assert qualify_action("anchore/sbom-action@v0", REGISTRY).decision is Decision.POSITIVE
    result = qualify_action("anchore/sbom-action/download-syft@v0", REGISTRY)
    assert result.decision is Decision.NEGATIVE
    assert result.reason_code == "EXCLUDED_ACTION_SUBPATH"


def test_action_matching_rejects_unversioned_or_dynamic_reference() -> None:
    assert qualify_action("anchore/sbom-action", REGISTRY).decision is Decision.INDETERMINATE
    assert qualify_action("anchore/sbom-action@${{ inputs.ref }}", REGISTRY).decision is (
        Decision.INDETERMINATE
    )


def test_cli_requires_generator_specific_semantics() -> None:
    positive = qualify_shell("syft scan . -o cyclonedx-json > sbom.json", "bash", REGISTRY)
    assert any(
        row.decision is Decision.POSITIVE and row.generator_id == "anchore_syft"
        for row in positive
    )
    negative = qualify_shell("trivy fs .", "bash", REGISTRY)
    assert all(row.decision is not Decision.POSITIVE for row in negative)


def test_dynamic_shell_command_abstains() -> None:
    result = qualify_shell("$(resolve_generator) scan .", "bash", REGISTRY)
    assert result[0].decision is Decision.INDETERMINATE


def test_windows_command_names_are_case_insensitive() -> None:
    result = qualify_shell("SBOM-TOOL-WIN-X64.EXE generate -b .", "powershell", REGISTRY)
    assert any(row.decision is Decision.POSITIVE for row in result)
