"""Executable contract for the reviewer-driven evidence ledger.

This module validates structure and provenance only.  It does not classify a
repository, inspect outcomes, or manufacture scientific records.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

import pyarrow as pa  # type: ignore[import-untyped]

from sbomtrail.config import find_repository_root, load_yaml_mapping


class LedgerIntegrityError(ValueError):
    """Raised when records violate the frozen evidence-ledger contract."""


class Decision(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INDETERMINATE = "INDETERMINATE"
    EXCLUDED = "EXCLUDED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class FinalState(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INDETERMINATE = "INDETERMINATE"
    EXCLUDED = "EXCLUDED"
    NOT_APPLICABLE_STRUCTURAL_CONSTRUCT = "NOT_APPLICABLE_STRUCTURAL_CONSTRUCT"


class Completeness(StrEnum):
    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


RUNTIME_TIMESTAMP_FIELDS: Final = frozenset({"retrieved_at_utc", "started_at", "completed_at"})
SCIENTIFIC_TABLE_EXEMPTIONS: Final = frozenset(
    {"source_request", "run_manifest", "record_provenance", "failure_exclusion"}
)
EVIDENCE_TABLES: Final = frozenset(
    {"workflow_invocation", "temporal_evidence", "dependency_path_lineage", "advisory_entry"}
)


def _json_value(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise LedgerIntegrityError("canonical JSON requires timezone-aware datetimes")
        return value.isoformat(timespec="microseconds").replace("+00:00", "Z")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise LedgerIntegrityError("canonical JSON object keys must be strings")
        return {key: _json_value(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        raise LedgerIntegrityError("canonical JSON forbids NaN and infinity")
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise LedgerIntegrityError(f"unsupported canonical JSON value: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Return stable UTF-8 JSON with recursively sorted object keys."""
    return json.dumps(
        _json_value(value),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def stable_record_id(table: str, natural_key: Mapping[str, Any]) -> str:
    """Hash a table-qualified natural key using the frozen canonical-JSON rule."""
    if not table or not natural_key:
        raise LedgerIntegrityError("stable IDs require a table and non-empty natural key")
    payload = canonical_json({"natural_key": natural_key, "table": table}).encode()
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ForeignKey:
    column: str
    target_table: str
    target_column: str


@dataclass(frozen=True)
class TableContract:
    name: str
    primary_key: tuple[str, ...]
    foreign_keys: tuple[ForeignKey, ...]
    schema: pa.Schema
    scientific_fields: tuple[str, ...]


@dataclass(frozen=True)
class EvidenceLedgerContract:
    schema_version: int
    ledger_version: str
    enums: Mapping[str, frozenset[str]]
    tables: Mapping[str, TableContract]

    def validate_rows(self, table_name: str, rows: Sequence[Mapping[str, Any]]) -> pa.Table:
        """Validate exact columns, Arrow types, enums, nullability, and primary-key uniqueness."""
        table_contract = self._table(table_name)
        expected = set(table_contract.schema.names)
        normalized: list[dict[str, Any]] = []
        seen: set[tuple[Any, ...]] = set()
        for index, row in enumerate(rows):
            extra = set(row) - expected
            missing = expected - set(row)
            if extra or missing:
                raise LedgerIntegrityError(
                    f"{table_name}[{index}] columns differ: "
                    f"missing={sorted(missing)}, extra={sorted(extra)}"
                )
            item = dict(row)
            self._validate_enums(table_contract, item, index)
            key = tuple(item[column] for column in table_contract.primary_key)
            if any(value is None for value in key):
                raise LedgerIntegrityError(f"{table_name}[{index}] has null primary key")
            if key in seen:
                raise LedgerIntegrityError(f"{table_name} has duplicate primary key {key!r}")
            seen.add(key)
            normalized.append(item)
        try:
            return pa.Table.from_pylist(normalized, schema=table_contract.schema)
        except (pa.ArrowInvalid, pa.ArrowTypeError) as error:
            raise LedgerIntegrityError(
                f"{table_name} violates its Arrow schema: {error}"
            ) from error

    def validate_ledger(self, records: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        """Validate declared tables plus cross-table scientific integrity invariants."""
        unknown = set(records) - set(self.tables)
        if unknown:
            raise LedgerIntegrityError(f"unknown ledger tables: {sorted(unknown)}")
        typed = {name: self.validate_rows(name, rows) for name, rows in records.items()}
        self._validate_foreign_keys(typed)
        self._validate_classification_links(typed)
        self._validate_provenance(typed)
        self._validate_decisions(typed)

    def scientific_schema(self, table_name: str) -> pa.Schema:
        """Return an export schema that cannot contain runtime/retrieval timestamps."""
        contract = self._table(table_name)
        return pa.schema([contract.schema.field(name) for name in contract.scientific_fields])

    def _table(self, name: str) -> TableContract:
        try:
            return self.tables[name]
        except KeyError as error:
            raise LedgerIntegrityError(f"unknown ledger table: {name}") from error

    def _validate_enums(self, contract: TableContract, row: Mapping[str, Any], index: int) -> None:
        for field in contract.schema:
            enum_name = _metadata_text(field.metadata, b"enum")
            if enum_name is None or row[field.name] is None:
                continue
            if row[field.name] not in self.enums[enum_name]:
                raise LedgerIntegrityError(
                    f"{contract.name}[{index}].{field.name} is not in enum {enum_name}"
                )

    def _validate_foreign_keys(self, typed: Mapping[str, pa.Table]) -> None:
        for name, table in typed.items():
            contract = self.tables[name]
            for foreign in contract.foreign_keys:
                target = typed.get(foreign.target_table)
                if target is None:
                    if any(value is not None for value in table[foreign.column].to_pylist()):
                        raise LedgerIntegrityError(
                            f"{name}.{foreign.column} requires table {foreign.target_table}"
                        )
                    continue
                target_keys = set(
                    zip(
                        target["run_id"].to_pylist(),
                        target[foreign.target_column].to_pylist(),
                        strict=True,
                    )
                )
                for run_id, value in zip(
                    table["run_id"].to_pylist(),
                    table[foreign.column].to_pylist(),
                    strict=True,
                ):
                    if value is not None and (run_id, value) not in target_keys:
                        raise LedgerIntegrityError(
                            f"orphan foreign key {name}.{foreign.column}=({run_id!r}, {value!r})"
                        )

    def _validate_classification_links(self, typed: Mapping[str, pa.Table]) -> None:
        decisions = typed.get("classification_decision")
        links = typed.get("classification_evidence")
        if decisions is None or decisions.num_rows == 0:
            return
        if links is None:
            raise LedgerIntegrityError("every classification requires classification_evidence")
        linked = set(
            zip(
                links["run_id"].to_pylist(),
                links["classification_id"].to_pylist(),
                strict=True,
            )
        )
        for key in zip(
            decisions["run_id"].to_pylist(),
            decisions["classification_id"].to_pylist(),
            strict=True,
        ):
            if key not in linked:
                raise LedgerIntegrityError(f"classification lacks evidence links: {key!r}")
        for table_name, record_id in zip(
            links["evidence_table"].to_pylist(),
            links["evidence_record_id"].to_pylist(),
            strict=True,
        ):
            if table_name not in EVIDENCE_TABLES or table_name not in typed:
                raise LedgerIntegrityError(
                    f"classification link names unavailable evidence table {table_name!r}"
                )
            id_column = self.tables[table_name].primary_key[-1]
            if record_id not in set(typed[table_name][id_column].to_pylist()):
                raise LedgerIntegrityError(
                    f"classification link names missing record {table_name}:{record_id}"
                )

    def _validate_provenance(self, typed: Mapping[str, pa.Table]) -> None:
        provenance = typed.get("record_provenance")
        for table_name in EVIDENCE_TABLES & typed.keys():
            table = typed[table_name]
            if table.num_rows == 0:
                continue
            if provenance is None:
                raise LedgerIntegrityError(f"{table_name} records require record_provenance")
            keys = set(
                zip(
                    provenance["run_id"].to_pylist(),
                    provenance["evidence_table"].to_pylist(),
                    provenance["evidence_record_id"].to_pylist(),
                    strict=True,
                )
            )
            id_column = self.tables[table_name].primary_key[-1]
            for run_id, record_id in zip(
                table["run_id"].to_pylist(), table[id_column].to_pylist(), strict=True
            ):
                if (run_id, table_name, record_id) not in keys:
                    raise LedgerIntegrityError(
                        f"scientific record lacks provenance: {table_name}:{record_id}"
                    )

    def _validate_decisions(self, typed: Mapping[str, pa.Table]) -> None:
        decisions = typed.get("classification_decision")
        if decisions is None:
            return
        for row in decisions.to_pylist():
            if row["final_classification"] == FinalState.NEGATIVE.value:
                if row["retrieval_completeness"] != Completeness.COMPLETE.value:
                    raise LedgerIntegrityError("NEGATIVE requires COMPLETE retrieval")
                component_values = (
                    row["workflow_classification"],
                    row["temporal_classification"],
                    row["dependency_classification"],
                    row["advisory_classification"],
                )
                if Decision.INDETERMINATE.value in component_values:
                    raise LedgerIntegrityError(
                        "INDETERMINATE component cannot collapse to NEGATIVE"
                    )
            if row["final_classification"] == FinalState.EXCLUDED.value and not row["reason_code"]:
                raise LedgerIntegrityError("EXCLUDED requires a versioned reason code")


def load_evidence_ledger_contract(path: Path | None = None) -> EvidenceLedgerContract:
    """Load and validate the frozen YAML contract, then generate Arrow schemas."""
    contract_path = path or find_repository_root() / "configs/revision_v1/evidence_ledger.yaml"
    raw = load_yaml_mapping(contract_path)
    enums_raw = _mapping(raw.get("enums"), "enums")
    enums = {
        name: frozenset(_string_sequence(values, f"enums.{name}"))
        for name, values in enums_raw.items()
    }
    tables_raw = _mapping(raw.get("tables"), "tables")
    tables: dict[str, TableContract] = {}
    for table_name, table_value in tables_raw.items():
        table_raw = _mapping(table_value, f"tables.{table_name}")
        fields_raw = _mapping(table_raw.get("fields"), f"tables.{table_name}.fields")
        primary_key = tuple(
            _string_sequence(table_raw.get("primary_key"), f"{table_name}.primary_key")
        )
        foreign_raw = _mapping(table_raw.get("foreign_keys", {}), f"{table_name}.foreign_keys")
        fields: list[pa.Field] = []
        scientific_fields: list[str] = []
        for field_name, field_value in fields_raw.items():
            definition = _mapping(field_value, f"{table_name}.{field_name}")
            type_name = str(definition.get("type"))
            arrow_type, enum_name = _arrow_type(type_name, enums)
            nullable = definition.get("nullable")
            if not isinstance(nullable, bool):
                raise LedgerIntegrityError(f"{table_name}.{field_name}.nullable must be bool")
            metadata = {b"contract_type": type_name.encode()}
            if enum_name is not None:
                metadata[b"enum"] = enum_name.encode()
            scientific = bool(definition.get("scientific_output", True))
            metadata[b"scientific_output"] = str(scientific).lower().encode()
            fields.append(pa.field(field_name, arrow_type, nullable=nullable, metadata=metadata))
            if scientific and field_name not in RUNTIME_TIMESTAMP_FIELDS:
                scientific_fields.append(field_name)
        field_names = set(fields_raw)
        if not primary_key or not set(primary_key) <= field_names:
            raise LedgerIntegrityError(f"{table_name} primary key uses undeclared columns")
        nonnullable = {field.name for field in fields if not field.nullable}
        if not set(primary_key) <= nonnullable:
            raise LedgerIntegrityError(f"{table_name} primary-key columns must be non-nullable")
        foreign_keys: list[ForeignKey] = []
        for column, target_value in foreign_raw.items():
            if (
                column not in field_names
                or not isinstance(target_value, str)
                or "." not in target_value
            ):
                raise LedgerIntegrityError(f"invalid foreign key {table_name}.{column}")
            target_table, target_column = target_value.split(".", 1)
            foreign_keys.append(ForeignKey(column, target_table, target_column))
        tables[table_name] = TableContract(
            table_name,
            primary_key,
            tuple(foreign_keys),
            pa.schema(fields),
            tuple(scientific_fields),
        )
    for table in tables.values():
        for foreign in table.foreign_keys:
            target = tables.get(foreign.target_table)
            if target is None or foreign.target_column not in target.schema.names:
                raise LedgerIntegrityError(
                    f"foreign key target missing: {foreign.target_table}.{foreign.target_column}"
                )
    return EvidenceLedgerContract(
        int(raw["schema_version"]), str(raw["ledger_version"]), enums, tables
    )


def _arrow_type(
    type_name: str, enums: Mapping[str, frozenset[str]]
) -> tuple[pa.DataType, str | None]:
    primitive: dict[str, pa.DataType] = {
        "string": pa.string(),
        "int32": pa.int32(),
        "int64": pa.int64(),
        "bool": pa.bool_(),
        "fixed_binary_32": pa.binary(32),
        "timestamp_us_utc": pa.timestamp("us", tz="UTC"),
    }
    if type_name in primitive:
        return primitive[type_name], None
    if type_name.startswith("enum_"):
        enum_name = type_name.removeprefix("enum_")
        if enum_name not in enums:
            raise LedgerIntegrityError(f"undefined enum type: {type_name}")
        return pa.dictionary(pa.int8(), pa.string()), enum_name
    raise LedgerIntegrityError(f"unsupported contract type: {type_name}")


def _mapping(value: Any, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise LedgerIntegrityError(f"{location} must be a string-keyed mapping")
    return value


def _string_sequence(value: Any, location: str) -> Sequence[str]:
    if (
        not isinstance(value, Sequence)
        or isinstance(value, (str, bytes))
        or not all(isinstance(item, str) for item in value)
    ):
        raise LedgerIntegrityError(f"{location} must be a sequence of strings")
    return value


def _metadata_text(metadata: Mapping[bytes, bytes] | None, key: bytes) -> str | None:
    if metadata is None or key not in metadata:
        return None
    return metadata[key].decode()
