"""Core parser contracts and deterministic identifiers for Phase 4G."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping
import hashlib
import json
import uuid

SCHEMA_VERSION = "2.0"
PARSER_NAMESPACE = uuid.UUID("71a70c4d-5369-52fd-91da-c27fca736ca4")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def deterministic_id(kind: str, *parts: object) -> str:
    material = "\x1f".join([kind, *(canonical_json(p) if isinstance(p, (dict, list, tuple)) else str(p) for p in parts)])
    return str(uuid.uuid5(PARSER_NAMESPACE, material))


def source_record_id(source_sha256: str, relative_path: str, locator: Mapping[str, Any]) -> str:
    return deterministic_id("source-record", source_sha256.lower(), relative_path.replace("\\", "/"), dict(locator))


def record_id(source_id: str, record_type: str, record_subtype: str, subrecord_key: str = "") -> str:
    return deterministic_id("normalized-record", source_id, record_type, record_subtype, subrecord_key, SCHEMA_VERSION.split(".")[0])


def raw_sha256(value: Any) -> str:
    raw = value if isinstance(value, bytes) else canonical_json(value).encode("utf-8", "surrogatepass")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ParseContext:
    case_id: str
    ingestion_id: str
    run_id: str
    case_job_id: str | None
    evidence_ids: tuple[str, ...]
    tool_id: str
    tool_version: str
    source_file: str
    source_relative_path: str
    source_sha256: str


@dataclass(frozen=True)
class OutputSelector:
    role: str
    relative_path_glob: str
    formats: tuple[str, ...]
    required: bool = True
    allow_empty: bool = False
    include_execution_logs: bool = False
    opaque: bool = False
    note: str = ""


@dataclass(frozen=True)
class FieldMapping:
    record_type: str
    record_subtype: str
    artifact_type: str
    evidence_status: str = "parsed_evidence"
    timestamp_fields: tuple[tuple[str, str], ...] = ()
    summary_fields: tuple[str, ...] = ()
    common_aliases: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ParserRegistration:
    tool_id: str
    parser_id: str
    parser_version: str
    strategy: str
    selectors: tuple[OutputSelector, ...]
    mappings: Mapping[str, FieldMapping]
    validation_status: str
    support_status: str = "supported"
    supported_tool_versions: tuple[str, ...] = ("*",)
    expected_record_types: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rejection:
    source_sha256: str
    source_relative_path: str
    source_locator: Mapping[str, Any]
    raw_sha256: str
    raw_excerpt: str
    error_code: str
    error_message: str
    field_name: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class ParseReport:
    parser_id: str
    parser_version: str
    tool_id: str
    source_relative_path: str
    source_sha256: str
    status: str = "succeeded"
    records_read: int = 0
    records_emitted: int = 0
    records_rejected: int = 0
    warnings: int = 0
    error_code: str | None = None
    error_message: str | None = None
    validation_status: str = "parser_defined"

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class ParseResult:
    records: Iterable[dict[str, Any]]
    rejections: list[Rejection]
    report: ParseReport
