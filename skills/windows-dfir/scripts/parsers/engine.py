"""Tool-output parsing engine built on the explicit registry."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any
import csv
import io
import json
import re

from .base import ParseContext, ParseReport, ParseResult, Rejection, raw_sha256, record_id, source_record_id
from .readers import ReaderError, iter_delimited, iter_json, iter_jsonl, iter_relaxed_json, iter_text
from .registry import get_registration, select_output
from .timestamps import timestamp_object

_TRID = re.compile(r"^\s*(?P<probability>\d+(?:\.\d+)?)%\s+\((?P<extension>[^)]*)\)\s+(?P<description>.+?)(?:\s+\((?P<points>\d+)/(?P<definitions>\d+)\))?\s*$")
_PDFID_COUNT = re.compile(r"^\s*(?P<label>/\S+|[A-Za-z][A-Za-z0-9 ]*?)\s+(?P<count>\d+)\s*$")


def _excerpt(raw: bytes, limit: int = 512) -> str:
    return raw[:limit].decode("utf-8", errors="backslashreplace")


def _first(record: Mapping[str, Any], names: Iterable[str], lowered: Mapping[str, Any] | None = None) -> Any:
    if lowered is None:
        lowered = {str(k).lower(): v for k, v in record.items()}
    for name in names:
        value = record.get(name)
        if value not in (None, ""):
            return value
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return None


def _summary(record: Mapping[str, Any], fields: tuple[str, ...], lowered: Mapping[str, Any] | None = None) -> str | None:
    values = [str(value) for field in fields if (value := _first(record, (field,), lowered)) not in (None, "")]
    return " | ".join(values) if values else None


def _source_index(locator: Mapping[str, Any]) -> int | None:
    for key in ("row", "line", "ordinal", "index"):
        value = locator.get(key)
        if isinstance(value, int):
            return value
    pointer = locator.get("pointer")
    if isinstance(pointer, str) and pointer.rsplit("/", 1)[-1].isdigit():
        return int(pointer.rsplit("/", 1)[-1])
    return None


def _normalize(raw_record: Mapping[str, Any], locator: Mapping[str, Any], context: ParseContext, mapping, *, subrecord_key: str = "",
               attributes: Mapping[str, Any] | None = None) -> dict[str, Any]:
    source_id = source_record_id(context.source_sha256, context.source_relative_path, locator)
    lowered = {str(k).lower(): v for k, v in raw_record.items()}
    times = []
    for entry in mapping.timestamp_fields:
        field, semantic = entry[0], entry[1]
        value = _first(raw_record, (field,), lowered)
        if value in (None, ""):
            continue
        epoch = entry[2] if len(entry) > 2 and entry[2] else ("unix_seconds" if field == "frame.time_epoch" else None)
        hint = entry[3] if len(entry) > 3 else ("UTC" if field.casefold().endswith("utc") else None)
        times.append(timestamp_object(value, semantic=semantic, source_field=field, timezone_hint=hint, epoch=epoch))
    primary = next((item for item in times if item["conversion_status"] == "converted"), times[0] if times else None)
    common: dict[str, Any] = {}
    for target, aliases in mapping.common_aliases.items():
        common[target] = _first(raw_record, aliases, lowered)
    # Event ID is a first-class pivot for Windows event/detection records.
    event_aliases = ("EventId", "EventID", "event_id", "eventid", "Event ID", "event_identifier")
    common["event_id"] = _first(raw_record, event_aliases, lowered)
    # Fixed adapter fields not covered by aliases.
    if "frame.number" in raw_record:
        common["frame_number"] = raw_record.get("frame.number")
    for target, aliases in {
        "src_port": ("tcp.srcport", "udp.srcport", "SourcePort", "src_port"),
        "dst_port": ("tcp.dstport", "udp.dstport", "DestinationPort", "dst_port"),
        "hash_md5": ("MD5", "md5"),
        "hash_sha1": ("SHA1", "sha1"),
        "hash_ssdeep": ("ssdeep", "fuzzy_hash"),
        "file_name": ("FileName", "Name", "filename"),
        "parent_pid": ("ParentProcessId", "PPID", "parent_pid"),
        "process_guid": ("ProcessGuid", "process_guid"),
    }.items():
        value = _first(raw_record, aliases, lowered)
        if value not in (None, ""):
            common[target] = value
    rid = record_id(source_id, mapping.record_type, mapping.record_subtype, subrecord_key)
    warnings = []
    for item in times:
        if item["conversion_status"] in ("timezone_unknown", "invalid", "out_of_range"):
            warnings.append({"code": "TIMESTAMP_NOT_CONVERTED", "field": item["source_field"], "status": item["conversion_status"]})
    return {
        "schema_version": "2.0",
        "record_id": rid,
        "source_record_id": source_id,
        "case_id": context.case_id,
        "ingestion_id": context.ingestion_id,
        "evidence_ids": list(context.evidence_ids),
        "run_id": context.run_id,
        "case_job_id": context.case_job_id,
        "source_tool": context.tool_id,
        "source_tool_version": context.tool_version,
        "source_file": context.source_file,
        "source_relative_path": context.source_relative_path.replace("\\", "/"),
        "source_sha256": context.source_sha256.lower(),
        "source_locator": dict(locator),
        "source_record_index": _source_index(locator),
        "record_type": mapping.record_type,
        "record_subtype": mapping.record_subtype,
        "artifact_type": mapping.artifact_type,
        "evidence_status": mapping.evidence_status,
        "timestamp_utc": primary["utc"] if primary else None,
        "timestamp_raw": primary["raw"] if primary else None,
        "timestamp_source_tz": primary["timezone_name"] if primary else None,
        "time_quality": primary["quality"] if primary else None,
        "summary": _summary(raw_record, mapping.summary_fields, lowered),
        "action": None,
        "common": common,
        "hostname": common.get("hostname"),
        "user_name": common.get("user_name"),
        "sid": common.get("sid"),
        "pid": common.get("pid"),
        "process_guid": common.get("process_guid"),
        "path_raw": common.get("path_raw"),
        "hash_sha256": common.get("hash_sha256"),
        "src_ip": common.get("src_ip"),
        "dst_ip": common.get("dst_ip"),
        "domain": common.get("domain"),
        "url": common.get("url"),
        "event_id": common.get("event_id"),
        "timestamps": times,
        "entities": [],
        "attributes": dict(attributes if attributes is not None else raw_record),
        "warnings": warnings,
    }


def _chainsaw_enrich(record: Mapping[str, Any]) -> dict[str, Any]:
    """Promote Chainsaw's nested EVTX System/EventData fields without losing raw data."""
    flat = dict(record)
    document = record.get("document") if isinstance(record.get("document"), dict) else {}
    data = document.get("data") if isinstance(document.get("data"), dict) else {}
    event = data.get("Event") if isinstance(data.get("Event"), dict) else {}
    system = event.get("System") if isinstance(event.get("System"), dict) else {}
    for key, value in system.items():
        if isinstance(value, dict):
            for child_key, child_value in value.items():
                if not isinstance(child_value, (dict, list)):
                    flat.setdefault(str(child_key), child_value)
        elif not isinstance(value, (dict, list)):
            flat.setdefault(str(key), value)
    if "EventID" in system:
        flat.setdefault("EventID", system.get("EventID"))
    event_data = event.get("EventData") if isinstance(event.get("EventData"), dict) else {}
    for key, value in event_data.items():
        if not isinstance(value, (dict, list)):
            flat.setdefault(str(key), value)
    return flat


def _hayabusa_enrich(record: Mapping[str, Any]) -> dict[str, Any]:
    """Promote scalar Details/ExtraFieldInfo values for pivot aliases; raw attributes stay intact."""
    flat = dict(record)
    for nested_key in ("Details", "ExtraFieldInfo"):
        nested = record.get(nested_key)
        if isinstance(nested, dict):
            for key, value in nested.items():
                if not isinstance(value, (dict, list)):
                    flat.setdefault(str(key), value)
    return flat


def _hashdeep(path: Path):
    header = None
    for locator, text, raw in iter_text(path, keep_empty=False):
        if text.startswith("%%%% size,"):
            header = next(csv.reader([text[5:]]))
            continue
        if text.startswith(("%%%%", "##")):
            continue
        if header is None:
            raise ReaderError("REQUIRED_HEADER_MISSING", "hashdeep size/hash header not found")
        values = next(csv.reader([text]))
        if len(values) != len(header):
            yield locator, ReaderError("CSV_COLUMN_COUNT", "hashdeep row/header mismatch"), raw
        else:
            yield locator, dict(zip(header, values)), raw


def _ssdeep(path: Path):
    rows = list(iter_text(path, keep_empty=False))
    if not rows:
        return
    header_locator, header, _ = rows[0]
    fields = next(csv.reader([header]))
    if len(fields) != 3 or fields[0].lower() != "ssdeep":
        raise ReaderError("REQUIRED_HEADER_MISSING", "invalid ssdeep header")
    for locator, text, raw in rows[1:]:
        values = next(csv.reader([text]))
        if len(values) != 2:
            yield locator, ReaderError("CSV_COLUMN_COUNT", "invalid ssdeep row"), raw
        else:
            yield locator, {"ssdeep": values[0], "filename": values[1]}, raw


def _trid(path: Path):
    source_file = None
    for locator, text, raw in iter_text(path, keep_empty=False):
        if text.strip().startswith("Collecting data from file:"):
            source_file = text.split(":", 1)[1].strip()
            continue
        match = _TRID.match(text)
        if match:
            row = match.groupdict()
            if source_file:
                row["SourceFile"] = source_file
            yield locator, row, raw


def _sevenzip(path: Path):
    block: dict[str, str] = {}
    block_start = 1
    ordinal = 0
    for locator, text, raw in iter_text(path, keep_empty=True):
        if text in ("--", "----------") or (not text and block):
            if block:
                ordinal += 1
                yield {"kind": "text_block", "line": block_start, "ordinal": ordinal}, block, json.dumps(block, sort_keys=True).encode()
                block = {}
            block_start = locator["line"] + 1
            continue
        if " = " in text:
            key, value = text.split(" = ", 1)
            block[key] = value
    if block:
        ordinal += 1
        yield {"kind": "text_block", "line": block_start, "ordinal": ordinal}, block, json.dumps(block, sort_keys=True).encode()


def _lines(path: Path):
    for locator, text, raw in iter_text(path, keep_empty=False):
        yield locator, {"value": text}, raw


def _pdfid(path: Path):
    source_file = None
    for locator, text, raw in iter_text(path, keep_empty=False):
        stripped = text.strip()
        if stripped.startswith("PDFiD "):
            parts = stripped.split(None, 2)
            if len(parts) == 3:
                source_file = parts[2].strip()
            yield locator, {"indicator": "PDFiD", "value": stripped, "version": parts[1] if len(parts) > 1 else "",
                             "SourceFile": source_file or ""}, raw
        elif stripped.startswith("PDF Header:"):
            yield locator, {"indicator": "PDF Header", "value": stripped.split(":", 1)[1].strip(),
                             "SourceFile": source_file or ""}, raw
        elif match := _PDFID_COUNT.match(text):
            yield locator, {"indicator": match.group("label").strip(), "count": match.group("count"),
                             "SourceFile": source_file or ""}, raw


def _ripgrep(path: Path):
    for locator, text, raw in iter_text(path, keep_empty=False):
        number, sep, value = text.partition(":")
        if not sep or not number.isdigit():
            yield locator, ReaderError("UNKNOWN_RECORD_VARIANT", "expected line_number:text"), raw
        else:
            yield locator, {"line_number": number, "match": value}, raw


def _regripper(path: Path):
    separator = re.compile(r"^\s*-{5,}\s*$")
    block: list[str] = []
    start = 1
    ordinal = 0

    def emit_block(lines: list[str], start_line: int, number: int):
        cleaned = [line for line in lines]
        while cleaned and not cleaned[0].strip():
            cleaned.pop(0)
        if not cleaned:
            return None
        plugin = cleaned[0].strip()
        if plugin.lower().startswith("plugin:"):
            plugin = plugin.split(":", 1)[1].strip()
        body = cleaned[1:]
        return {"kind": "text_block", "line": start_line, "ordinal": number}, {
            "plugin": plugin, "lines": body}, "\n".join(cleaned).encode("utf-8")

    for locator, text, raw in iter_text(path, keep_empty=True):
        if separator.match(text):
            if block:
                ordinal += 1
                item = emit_block(block, start, ordinal)
                if item:
                    yield item
            block = []
            start = locator["line"] + 1
            continue
        if not block and not text.strip():
            continue
        if not block:
            start = locator["line"]
        block.append(text)
    if block:
        ordinal += 1
        item = emit_block(block, start, ordinal)
        if item:
            yield item


def _reader(strategy: str, path: Path, fmt: str):
    if strategy == "hashdeep": return _hashdeep(path)
    if strategy == "ssdeep": return _ssdeep(path)
    if strategy == "trid": return _trid(path)
    if strategy == "sevenzip": return _sevenzip(path)
    if strategy == "lines": return _lines(path)
    if strategy == "pdfid": return _pdfid(path)
    if strategy == "ripgrep": return _ripgrep(path)
    if strategy == "regripper": return _regripper(path)
    if fmt == "csv": return iter_delimited(path)
    if fmt == "tsv": return iter_delimited(path, delimiter="\t")
    if fmt == "jsonl": return iter_jsonl(path)
    if strategy == "json_items": return iter_json(path, record_keys=("items",))
    if strategy == "relaxed_json": return iter_relaxed_json(path)
    if fmt == "json": return iter_json(path)
    if fmt == "text": return _lines(path)
    raise ReaderError("UNSUPPORTED_OUTPUT_ROLE", f"no reader for format {fmt}")


def parse_output(path: str | Path, context: ParseContext, *, role: str | None = None) -> ParseResult:
    source = Path(path)
    registration = get_registration(context.tool_id)
    selection = select_output(context.tool_id, context.source_relative_path)
    if role is None:
        if selection is None:
            report = ParseReport(registration.parser_id, registration.parser_version, context.tool_id, context.source_relative_path, context.source_sha256, status="failed", error_code="UNCLAIMED_OUTPUT", error_message="no selector matched", validation_status=registration.validation_status)
            return ParseResult((), [], report)
        selector = selection[1]
        role = selector.role
    else:
        selector = next((item for item in registration.selectors if item.role == role), None)
        if selector is None:
            raise ValueError(f"unknown role {role}")
    report = ParseReport(registration.parser_id, registration.parser_version, context.tool_id, context.source_relative_path, context.source_sha256, validation_status=registration.validation_status)
    if registration.support_status != "supported" or selector.opaque:
        report.status = "unsupported"
        report.error_code = "UNSUPPORTED_OUTPUT_ROLE"
        report.error_message = selector.note or "opaque output intentionally unsupported"
        return ParseResult((), [], report)
    mapping = registration.mappings.get(role)
    if mapping is None and registration.strategy == "sevenzip":
        mapping = registration.mappings.get("archive")
    if mapping is None:
        report.status, report.error_code, report.error_message = "failed", "UNSUPPORTED_OUTPUT_ROLE", f"no mapping for role {role}"
        return ParseResult((), [], report)
    rejections: list[Rejection] = []

    def generate() -> Iterator[dict[str, Any]]:
        try:
            for locator, value, raw in _reader(registration.strategy, source, selector.formats[0]):
                report.records_read += 1
                if isinstance(value, ReaderError):
                    rejections.append(Rejection(context.source_sha256, context.source_relative_path, locator, raw_sha256(raw), _excerpt(raw), value.code, str(value)))
                    report.records_rejected += 1
                    continue
                raw_attributes = value
                selected_value = value
                if isinstance(value, dict) and registration.tool_id == "chainsaw":
                    selected_value = _chainsaw_enrich(value)
                elif isinstance(value, dict) and registration.tool_id == "hayabusa" and role == "timeline_jsonl":
                    selected_value = _hayabusa_enrich(value)
                subkey = ""
                selected_mapping = mapping
                if registration.strategy == "sevenzip":
                    selected_mapping = registration.mappings["archive" if value.get("Type") and str(value.get("Path", "")).lower().endswith((".zip", ".7z", ".rar", ".tar")) else "entry"]
                    subkey = str(locator.get("ordinal", ""))
                record = _normalize(selected_value, locator, context, selected_mapping, subrecord_key=subkey,
                                    attributes=raw_attributes)
                report.records_emitted += 1
                report.warnings += len(record["warnings"])
                yield record
        except ReaderError as exc:
            report.status = "failed" if report.records_emitted == 0 else "partial"
            report.error_code, report.error_message = exc.code, str(exc)
        if report.records_rejected and report.status == "succeeded":
            report.status = "partial"
    return ParseResult(generate(), rejections, report)
