from sbomtrail.revision.repository import RepositoryState, snapshot_from_github_metadata


def _payload(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "full_name": "NewOwner/Project",
        "node_id": "R_123",
        "id": 42,
        "html_url": "https://github.com/NewOwner/Project",
        "default_branch": "main",
        "fork": False,
        "archived": False,
        "disabled": False,
    }
    value.update(changes)
    return value


def test_requested_and_canonical_identity_are_both_preserved() -> None:
    row = snapshot_from_github_metadata(
        "OldOwner/Project", _payload(), pinned_default_tip_sha="a" * 40
    )
    assert row.normalized_requested_identity == "oldowner/project"
    assert row.canonical_repository == "newowner/project"
    assert row.redirect_alias_status == "redirect_or_transfer"
    assert row.state is RepositoryState.ELIGIBLE


def test_missing_tip_is_indeterminate_not_negative() -> None:
    row = snapshot_from_github_metadata("NewOwner/Project", _payload(), pinned_default_tip_sha=None)
    assert row.state is RepositoryState.INDETERMINATE
    assert row.reason_code == "DEFAULT_TIP_NOT_PINNED"


def test_fork_is_explicitly_excluded() -> None:
    row = snapshot_from_github_metadata(
        "NewOwner/Project", _payload(fork=True), pinned_default_tip_sha="a" * 40
    )
    assert row.state is RepositoryState.EXCLUDED
    assert row.reason_code == "FORK_EXCLUDED"
