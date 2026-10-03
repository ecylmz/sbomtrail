from __future__ import annotations

import csv
import io
import json
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
import polars as pl

from sbomtrail.identity import normalize_github_repository, resolve_repository_identity

_SPREADSHEET_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_NOVIKOV_ROOT = "sbom_scanning-983af7f9996c855c556c20c5d4db8068784ee937/data_1745108546/"


def _identity_row(
    *,
    source_id: str,
    source_record_id: str,
    raw_reference: str | None,
    source_path: Path,
    source_locator: str,
    source_record_count: int = 1,
    notes: str | None = None,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "raw_repository_reference": raw_reference,
        "canonical_repository": None,
        "canonical_url": None,
        "identity_status": "missing" if not raw_reference else "invalid",
        "identity_relation": None,
        "source_path": str(source_path),
        "source_locator": source_locator,
        "source_record_count": source_record_count,
        "is_fork": None,
        "is_mirror": None,
        "operational_adoption_evidence": False,
        "notes": notes,
    }
    if not raw_reference:
        return base
    try:
        identity = resolve_repository_identity(raw_reference)
    except ValueError as error:
        base["notes"] = f"{notes + '; ' if notes else ''}{error}"
        return base
    base.update(
        {
            "canonical_repository": identity.canonical_repository,
            "canonical_url": identity.canonical_url,
            "identity_status": "normalized",
            "identity_relation": identity.relation.value,
        }
    )
    return base


def _xlsx_shared_strings(workbook: zipfile.ZipFile) -> list[str]:
    values: list[str] = []
    with workbook.open("xl/sharedStrings.xml") as handle:
        for _, element in ET.iterparse(handle, events=("end",)):
            if element.tag == f"{_SPREADSHEET_NS}si":
                values.append(
                    "".join(node.text or "" for node in element.iter(f"{_SPREADSHEET_NS}t"))
                )
                element.clear()
    return values


def _xlsx_cell_value(cell: ET.Element, shared_strings: list[str]) -> str:
    value_node = cell.find(f"{_SPREADSHEET_NS}v")
    value = "" if value_node is None else (value_node.text or "")
    if cell.attrib.get("t") == "s" and value:
        return shared_strings[int(value)]
    if cell.attrib.get("t") == "inlineStr":
        return "".join(node.text or "" for node in cell.iter(f"{_SPREADSHEET_NS}t"))
    return value


def extract_nocera_identities(package_path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with zipfile.ZipFile(package_path) as package:
        workbook_bytes = package.read("data.xlsx")
    with zipfile.ZipFile(io.BytesIO(workbook_bytes)) as workbook:
        shared_strings = _xlsx_shared_strings(workbook)
        with workbook.open("xl/worksheets/sheet2.xml") as sheet:
            for _, element in ET.iterparse(sheet, events=("end",)):
                if element.tag != f"{_SPREADSHEET_NS}row":
                    continue
                row_number = int(element.attrib["r"])
                if row_number == 1:
                    element.clear()
                    continue
                repository_cell = next(
                    (
                        cell
                        for cell in element.findall(f"{_SPREADSHEET_NS}c")
                        if cell.attrib.get("r", "").startswith("A")
                    ),
                    None,
                )
                reference = (
                    _xlsx_cell_value(repository_cell, shared_strings)
                    if repository_cell is not None
                    else None
                )
                rows.append(
                    _identity_row(
                        source_id="nocera-adoption",
                        source_record_id=f"Repositories!A{row_number}",
                        raw_reference=reference,
                        source_path=package_path,
                        source_locator="data.xlsx/Repositories",
                        notes="Replication workbook repository sampling-frame row.",
                    )
                )
                element.clear()
    return rows


def extract_novikov_identities(package_path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    with tarfile.open(package_path) as package:
        sbom_member = package.extractfile(f"{_NOVIKOV_ROOT}sbom_list.csv")
        repos_member = package.extractfile(f"{_NOVIKOV_ROOT}repos_info.json")
        if sbom_member is None or repos_member is None:
            raise ValueError("Novikov replication package is missing required latest data files")
        sbom_rows = list(csv.DictReader(io.StringIO(sbom_member.read().decode("utf-8"))))
        repositories = json.loads(repos_member.read())

    processed_repositories = sum(
        len(owner_repositories)
        for owner_repositories in repositories.values()
        if isinstance(owner_repositories, dict)
    )
    name_count = len({str(row["name"]).lower() for row in sbom_rows})
    canonical_counts: Counter[str] = Counter()
    representative: dict[str, str] = {}
    for row in sbom_rows:
        reference = str(row["URL"])
        canonical = normalize_github_repository(reference)
        canonical_counts[canonical] += 1
        representative.setdefault(canonical, reference)

    rows = [
        _identity_row(
            source_id="novikov-policy",
            source_record_id=f"sbom_list.csv:{canonical}",
            raw_reference=representative[canonical],
            source_path=package_path,
            source_locator=f"{_NOVIKOV_ROOT}sbom_list.csv",
            source_record_count=count,
            notes="Grouped policy-driven SBOM file rows; count preserves file multiplicity.",
        )
        for canonical, count in sorted(canonical_counts.items())
    ]
    metrics = {
        "processed_repositories": processed_repositories,
        "policy_driven_sbom_files": len(sbom_rows),
        "repository_name_count": name_count,
        "canonical_repository_count": len(canonical_counts),
    }
    return rows, metrics


def _github_reference_from_sbom(document: dict[str, Any]) -> str | None:
    sbom = document.get("sbom")
    if not isinstance(sbom, dict):
        return None
    packages = sbom.get("packages")
    if not isinstance(packages, list):
        return None
    described_ids = {
        relationship.get("relatedSpdxElement")
        for relationship in sbom.get("relationships", [])
        if isinstance(relationship, dict) and relationship.get("relationshipType") == "DESCRIBES"
    }
    ordered_packages = sorted(
        (item for item in packages if isinstance(item, dict)),
        key=lambda item: item.get("SPDXID") not in described_ids,
    )
    for package in ordered_packages:
        location = package.get("downloadLocation")
        if isinstance(location, str) and "github.com" in location.lower():
            return location
        for external in package.get("externalRefs", []):
            if not isinstance(external, dict):
                continue
            locator = external.get("referenceLocator")
            if isinstance(locator, str) and locator.lower().startswith("pkg:github/"):
                return locator[len("pkg:github/") :].split("@", 1)[0]
    return None


def _decode_json_documents(content: bytes) -> list[dict[str, Any]]:
    """Decode one or more whitespace-separated JSON objects from a dataset member."""
    text = content.decode("utf-8")
    decoder = json.JSONDecoder()
    offset = 0
    documents: list[dict[str, Any]] = []
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset >= len(text):
            break
        value, offset = decoder.raw_decode(text, offset)
        if not isinstance(value, dict):
            raise json.JSONDecodeError(
                "Top-level SBOM record is not an object",
                text,
                offset,
            )
        documents.append(value)
    return documents


def extract_github_100k_identities(package_path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with zipfile.ZipFile(package_path) as package:
        members = sorted(
            (info for info in package.infolist() if not info.is_dir()),
            key=lambda info: info.filename,
        )
        for member in members:
            try:
                documents = _decode_json_documents(package.read(member))
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                rows.append(
                    _identity_row(
                        source_id="github-100k-sboms",
                        source_record_id=member.filename,
                        raw_reference=None,
                        source_path=package_path,
                        source_locator=member.filename,
                        notes=f"Invalid JSON: {type(error).__name__}",
                    )
                )
                continue
            for document_index, document in enumerate(documents, start=1):
                reference = _github_reference_from_sbom(document)
                rows.append(
                    _identity_row(
                        source_id="github-100k-sboms",
                        source_record_id=f"{member.filename}#{document_index}",
                        raw_reference=reference,
                        source_path=package_path,
                        source_locator=member.filename,
                        notes=(
                            "Researcher-generated GitHub dependency-graph snapshot; "
                            "identity only, never treatment evidence."
                        ),
                    )
                )
    return rows


def wild_origin_metrics_and_overlap(
    origins_path: Path,
    candidates: pl.DataFrame,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    connection = duckdb.connect()
    connection.execute("PRAGMA threads=4")
    connection.register("candidate_identities", candidates.to_arrow())
    scan = (
        f"read_csv('{origins_path}', "
        "columns={'swhid':'VARCHAR','origin_url':'VARCHAR'}, "
        "header=true, compression='zstd', strict_mode=false, null_padding=true)"
    )
    canonical_expression = r"""lower(regexp_replace(
        regexp_extract(
            origin_url,
            '^https?://(?:www\.)?github\.com/([^/]+/[^/?#]+)',
            1
        ),
        '\.git$',
        ''
    ))"""
    github_filter = (
        r"regexp_matches(origin_url, "
        r"'^https?://(www\.)?github\.com/[^/]+/[^/]+')"
    )
    aggregate = connection.sql(
        f"""
        SELECT
            count(*) AS total_origin_rows,
            count(*) FILTER (WHERE {github_filter}) AS github_origin_rows,
            count(DISTINCT {canonical_expression})
                FILTER (WHERE {github_filter}) AS unique_github_repositories
        FROM {scan}
        """
    ).fetchone()
    if aggregate is None:
        raise RuntimeError("Wild SBOM origin aggregation returned no row")

    overlaps = connection.sql(
        f"""
        WITH wild AS (
            SELECT DISTINCT {canonical_expression} AS canonical_repository
            FROM {scan}
            WHERE {github_filter}
        )
        SELECT
            candidate.source_id,
            count(DISTINCT candidate.canonical_repository) AS overlap_count
        FROM candidate_identities AS candidate
        INNER JOIN wild USING (canonical_repository)
        GROUP BY candidate.source_id
        ORDER BY candidate.source_id
        """
    ).fetchall()
    connection.close()

    computed_at = datetime.now(tz=UTC).isoformat()
    total_rows, github_rows, unique_github = (int(value) for value in aggregate)
    metrics = [
        {
            "source_id": "wild-sboms",
            "metric": "total_origin_rows",
            "value": total_rows,
            "denominator": None,
            "unit": "origin_row",
            "source_path": str(origins_path),
            "computed_at": computed_at,
            "notes": "Blank line after the CSV header is ignored by the explicit parser.",
        },
        {
            "source_id": "wild-sboms",
            "metric": "github_origin_rows",
            "value": github_rows,
            "denominator": total_rows,
            "unit": "origin_row",
            "source_path": str(origins_path),
            "computed_at": computed_at,
            "notes": "Syntactically valid github.com origins; no adoption meaning is assigned.",
        },
        {
            "source_id": "wild-sboms",
            "metric": "unique_github_repositories",
            "value": unique_github,
            "denominator": github_rows,
            "unit": "canonical_repository",
            "source_path": str(origins_path),
            "computed_at": computed_at,
            "notes": "Case-folded owner/name with trailing .git removed.",
        },
    ]
    overlap_rows = [
        {
            "source_id_a": "wild-sboms",
            "source_id_b": str(source_id),
            "overlap_count": int(count),
            "identity_unit": "canonical_repository",
            "computed_at": computed_at,
        }
        for source_id, count in overlaps
    ]
    return metrics, overlap_rows


def pairwise_source_overlap(identity_map: pl.DataFrame) -> list[dict[str, Any]]:
    valid = identity_map.filter(pl.col("identity_status") == "normalized")
    sources = sorted(valid.get_column("source_id").unique().to_list())
    source_sets = {
        source: set(
            valid.filter(pl.col("source_id") == source)
            .get_column("canonical_repository")
            .drop_nulls()
            .to_list()
        )
        for source in sources
    }
    computed_at = datetime.now(tz=UTC).isoformat()
    return [
        {
            "source_id_a": left,
            "source_id_b": right,
            "overlap_count": len(source_sets[left] & source_sets[right]),
            "identity_unit": "canonical_repository",
            "computed_at": computed_at,
        }
        for left_index, left in enumerate(sources)
        for right in sources[left_index + 1 :]
    ]
