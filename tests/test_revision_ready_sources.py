from __future__ import annotations

import hashlib
from pathlib import Path

import duckdb

from sbomtrail.revision.ready_sources import materialize_wild_github_memberships


def test_wild_materialization_has_no_score_or_top_k_filter(tmp_path: Path) -> None:
    source = tmp_path / "origins.csv"
    source.write_text(
        "swhid,origin_url\n\n"
        "swh:1:cnt:a,https://github.com/Owner/Repo.git\n"
        "swh:1:cnt:b,https://gitlab.com/other/repo\n"
        "swh:1:cnt:c,https://github.com/Second/Project/tree/main\n",
        encoding="utf-8",
    )
    output = tmp_path / "memberships.parquet"
    materialize_wild_github_memberships(source, output)
    rows = duckdb.read_parquet(str(output)).fetchall()
    assert [row[-1] for row in rows] == ["owner/repo", "second/project"]
    first_hash = hashlib.sha256(output.read_bytes()).hexdigest()
    replay = tmp_path / "replay.parquet"
    materialize_wild_github_memberships(source, replay)
    assert hashlib.sha256(replay.read_bytes()).hexdigest() == first_hash
