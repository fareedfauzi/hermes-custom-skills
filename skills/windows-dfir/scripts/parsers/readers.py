"""Bounded, evidence-preserving stdlib readers.

Streaming readers yield ``(locator, value, raw_bytes)``. They never decode with
replacement and never infer a dialect or encoding from content heuristics.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any
import codecs
import csv
import io
import json
import os
import re
import sqlite3
import xml.etree.ElementTree as ET

DEFAULT_MAX_FIELD = 8 * 1024 * 1024
DEFAULT_MAX_RECORD = 16 * 1024 * 1024
DEFAULT_MAX_DOCUMENT = 64 * 1024 * 1024


class ReaderError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def detect_encoding(path: Path, *, legacy_encoding: str | None = None) -> str:
    with path.open("rb") as handle:
        prefix = handle.read(4)
    if prefix.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf-32"
    if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return legacy_encoding or "utf-8"


def _bounded_text_lines(path: Path, *, encoding: str | None = None, max_record_bytes: int = DEFAULT_MAX_RECORD) -> Iterator[tuple[int, str, bytes]]:
    selected = encoding or detect_encoding(path)
    try:
        with path.open("rb") as handle:
            for line_number, raw in enumerate(handle, 1):
                if len(raw) > max_record_bytes:
                    raise ReaderError("ROW_TOO_LARGE", f"line {line_number} exceeds {max_record_bytes} bytes")
                try:
                    text = raw.decode(selected, errors="strict")
                except UnicodeDecodeError as exc:
                    raise ReaderError("UNSUPPORTED_ENCODING", f"line {line_number}: {exc}") from exc
                yield line_number, text.rstrip("\r\n"), raw
    except OSError as exc:
        raise ReaderError("OUTPUT_NOT_FOUND", str(exc)) from exc


def iter_text(path: Path, *, encoding: str | None = None, keep_empty: bool = True, max_record_bytes: int = DEFAULT_MAX_RECORD):
    for line_number, text, raw in _bounded_text_lines(path, encoding=encoding, max_record_bytes=max_record_bytes):
        if keep_empty or text:
            yield {"kind": "text_line", "line": line_number}, text, raw


def iter_delimited(path: Path, *, delimiter: str = ",", encoding: str | None = None, required_headers: Sequence[str] = (), max_field_size: int = DEFAULT_MAX_FIELD):
    old_limit = csv.field_size_limit()
    csv.field_size_limit(max_field_size)
    try:
        selected = encoding or detect_encoding(path)
        with path.open("r", encoding=selected, errors="strict", newline="") as handle:
            reader = csv.DictReader(handle, delimiter=delimiter, dialect="excel", strict=True)
            if not reader.fieldnames:
                raise ReaderError("REQUIRED_HEADER_MISSING", "missing delimited header")
            headers = [h.strip() if h is not None else "" for h in reader.fieldnames]
            if len(set(headers)) != len(headers):
                raise ReaderError("DUPLICATE_HEADER", "duplicate delimited header")
            missing = [h for h in required_headers if h not in headers]
            if missing:
                raise ReaderError("REQUIRED_HEADER_MISSING", f"missing headers: {', '.join(missing)}")
            reader.fieldnames = headers
            for row_number, row in enumerate(reader, 2):
                extras = row.pop(None, None)
                if extras:
                    raw = json.dumps(row, ensure_ascii=False).encode("utf-8")
                    yield {"kind": "csv_row", "row": row_number}, ReaderError("CSV_COLUMN_COUNT", f"extra columns at row {row_number}"), raw
                    continue
                missing_values = any(value is None for value in row.values())
                cooked = {str(k): ("" if v is None else v) for k, v in row.items()}
                raw = json.dumps(cooked, ensure_ascii=False, sort_keys=True).encode("utf-8")
                if missing_values:
                    yield {"kind": "csv_row", "row": row_number}, ReaderError("CSV_COLUMN_COUNT", f"missing columns at row {row_number}"), raw
                else:
                    yield {"kind": "csv_row", "row": row_number}, cooked, raw
    except UnicodeError as exc:
        raise ReaderError("UNSUPPORTED_ENCODING", str(exc)) from exc
    except csv.Error as exc:
        raise ReaderError("SOURCE_FILE_TRUNCATED", str(exc)) from exc
    finally:
        csv.field_size_limit(old_limit)


def iter_jsonl(path: Path, *, encoding: str | None = None, max_record_bytes: int = DEFAULT_MAX_RECORD):
    for line_number, text, raw in _bounded_text_lines(path, encoding=encoding, max_record_bytes=max_record_bytes):
        if not text.strip():
            continue
        locator = {"kind": "jsonl_line", "line": line_number}
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            yield locator, ReaderError("JSONL_DECODE", str(exc)), raw
            continue
        if not isinstance(value, dict):
            yield locator, ReaderError("UNKNOWN_RECORD_VARIANT", "JSONL record must be an object"), raw
            continue
        yield locator, value, raw


def _no_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"DUPLICATE_JSON_KEY: {key}")
        result[key] = value
    return result


def iter_json(path: Path, *, max_document_bytes: int = DEFAULT_MAX_DOCUMENT, record_keys: Sequence[str] = ("records", "events", "results", "data")):
    size = path.stat().st_size
    if size > max_document_bytes:
        raise ReaderError("SOURCE_FILE_TOO_LARGE", f"JSON document is {size} bytes; limit is {max_document_bytes}")
    try:
        with path.open("r", encoding=detect_encoding(path), errors="strict") as handle:
            value = json.load(handle, object_pairs_hook=_no_duplicate_json_keys)
    except (UnicodeError, ValueError) as exc:
        raise ReaderError("INVALID_JSON_DOCUMENT", str(exc)) from exc
    records: Any = value
    pointer = ""
    if isinstance(value, dict):
        for key in record_keys:
            if isinstance(value.get(key), list):
                records, pointer = value[key], f"/{key}"
                break
        else:
            records = [value]
    if not isinstance(records, list):
        raise ReaderError("UNSUPPORTED_SOURCE_SCHEMA", "expected object, array, or recognized record array")
    for index, record in enumerate(records):
        locator = {"kind": "json_pointer", "pointer": f"{pointer}/{index}"}
        raw = json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if not isinstance(record, dict):
            yield locator, ReaderError("UNKNOWN_RECORD_VARIANT", "JSON record must be an object"), raw
        else:
            yield locator, record, raw


class _RelaxedJsonParser:
    """Tolerant parser for LECmd/JLECmd relaxed JSON output.

    These tools emit unquoted keys, unquoted scalar values and JavaScript-style
    booleans. This parser never evaluates input: it only accepts the observed
    object/array/key/value grammar and rejects duplicate keys.
    """

    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.length = len(text)
        self.line = 1

    def error(self, message: str):
        raise ReaderError("INVALID_RELAXED_JSON", f"{message} at line {self.line}")

    def skip_ws(self):
        while self.pos < self.length and self.text[self.pos] in " \t\r\n":
            if self.text[self.pos] == "\n":
                self.line += 1
            self.pos += 1

    def peek(self) -> str:
        self.skip_ws()
        return self.text[self.pos] if self.pos < self.length else ""

    def parse_quoted(self) -> str:
        # LECmd/JLECmd do not JSON-escape backslashes inside Windows paths, so
        # treat raw backslashes literally and only treat an escaped quote as a
        # quote character. This avoids turning "\t" in a path into a tab.
        start = self.pos
        if self.pos >= self.length or self.text[self.pos] != '"':
            self.error("expected quoted string")
        i = self.pos + 1
        chars: list[str] = []
        while i < self.length:
            char = self.text[i]
            if char == '"':
                self.line += self.text.count("\n", start, i + 1)
                self.pos = i + 1
                return "".join(chars)
            if char == "\\" and i + 1 < self.length and self.text[i + 1] == '"':
                chars.append('"')
                i += 2
                continue
            if char == "\n":
                self.line += 1
            chars.append(char)
            i += 1
        self.error("unterminated quoted string")

    def bare_token(self, stops: str) -> str:
        start = self.pos
        while self.pos < self.length and self.text[self.pos] not in stops:
            self.pos += 1
        return self.text[start:self.pos].strip()

    def parse_scalar(self, token: str):
        lowered = token.casefold()
        if lowered in ("true", "false"):
            return lowered == "true"
        if lowered in ("null", "none"):
            return None
        if re.fullmatch(r"-?\d+", token):
            return int(token)
        if re.fullmatch(r"-?\d+\.\d+", token):
            return float(token)
        return token

    def parse_object(self) -> dict:
        self.skip_ws()
        if self.peek() != "{":
            self.error("expected '{'")
        self.pos += 1
        result: dict[str, Any] = {}
        while True:
            self.skip_ws()
            if self.pos >= self.length:
                self.error("unterminated object")
            if self.text[self.pos] == "}":
                self.pos += 1
                return result
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == '"':
                key = self.parse_quoted()
            else:
                key = self.bare_token(":\r\n}")
                if key.endswith(":"):
                    key = key[:-1].strip()
            if not key:
                self.error("empty object key")
            if self.peek() != ":":
                self.error(f"expected ':' after key {key!r}")
            self.pos += 1
            value = self.parse_value()
            if key in result:
                raise ReaderError("DUPLICATE_JSON_KEY", f"duplicate key {key!r} at line {self.line}")
            result[key] = value
            self.skip_ws()
            if self.pos < self.length and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.length and self.text[self.pos] == "}":
                self.pos += 1
                return result
            if self.pos >= self.length:
                self.error("unterminated object")
            if self.text[self.pos] == "\n":
                continue
            self.error("expected ',' or '}'")

    def parse_array(self) -> list:
        self.skip_ws()
        if self.peek() != "[":
            self.error("expected '['")
        self.pos += 1
        result: list[Any] = []
        while True:
            self.skip_ws()
            if self.pos >= self.length:
                self.error("unterminated array")
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            result.append(self.parse_value())
            self.skip_ws()
            if self.pos >= self.length:
                self.error("unterminated array")
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            self.error("expected ',' or ']'")

    def parse_value(self):
        self.skip_ws()
        if self.pos >= self.length:
            self.error("unexpected end of document")
        char = self.text[self.pos]
        if char == "{":
            return self.parse_object()
        if char == "[":
            return self.parse_array()
        if char == '"':
            return self.parse_quoted()
        token = self.bare_token(",]}\r\n")
        if not token:
            self.error("expected value")
        return self.parse_scalar(token)

    def parse_document(self):
        self.skip_ws()
        if self.pos >= self.length:
            self.error("empty document")
        value = self.parse_value()
        self.skip_ws()
        if self.pos < self.length:
            self.error("trailing content after JSON value")
        return value


def iter_relaxed_json(path: Path, *, max_document_bytes: int = DEFAULT_MAX_DOCUMENT):
    size = path.stat().st_size
    if size > max_document_bytes:
        raise ReaderError("SOURCE_FILE_TOO_LARGE", f"JSON document is {size} bytes; limit is {max_document_bytes}")
    try:
        with path.open("r", encoding=detect_encoding(path), errors="strict") as handle:
            text = handle.read()
    except UnicodeError as exc:
        raise ReaderError("UNSUPPORTED_ENCODING", str(exc)) from exc
    value = _RelaxedJsonParser(text).parse_document()
    records: Any = value
    pointer = ""
    if isinstance(value, dict):
        records = [value]
    elif not isinstance(value, list):
        raise ReaderError("UNSUPPORTED_SOURCE_SCHEMA", "expected object or array")
    for index, record in enumerate(records):
        locator = {"kind": "relaxed_json_pointer", "pointer": f"{pointer}/{index}" if isinstance(value, list) else "/"}
        raw = json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if not isinstance(record, dict):
            yield locator, ReaderError("UNKNOWN_RECORD_VARIANT", "relaxed JSON record must be an object"), raw
        else:
            yield locator, record, raw


def iter_xml(path: Path, *, record_tags: Sequence[str], max_document_bytes: int = DEFAULT_MAX_DOCUMENT):
    size = path.stat().st_size
    if size > max_document_bytes:
        raise ReaderError("SOURCE_FILE_TOO_LARGE", f"XML document is {size} bytes; limit is {max_document_bytes}")
    # XML entity expansion is not needed by forensic tool outputs. Reject
    # DTD/entity declarations up front so stdlib ElementTree cannot expand
    # untrusted entities into memory bombs.
    with path.open("rb") as scan:
        overlap = b""
        while chunk := scan.read(1024 * 1024):
            window = (overlap + chunk).upper()
            if b"<!DOCTYPE" in window or b"<!ENTITY" in window:
                raise ReaderError("UNSAFE_XML_DOCUMENT", "DTD/entity declarations are not allowed")
            overlap = window[-16:]
    wanted = set(record_tags)
    ordinal = 0
    try:
        for event, element in ET.iterparse(path, events=("end",)):
            tag = element.tag.rsplit("}", 1)[-1]
            if tag not in wanted:
                continue
            ordinal += 1
            value = {"@attributes": dict(element.attrib)}
            for child in element:
                child_tag = child.tag.rsplit("}", 1)[-1]
                child_value = child.text or ""
                if child_tag in value:
                    current = value[child_tag]
                    value[child_tag] = current + [child_value] if isinstance(current, list) else [current, child_value]
                else:
                    value[child_tag] = child_value
            raw = ET.tostring(element, encoding="utf-8")
            yield {"kind": "xml_element", "tag": tag, "ordinal": ordinal}, value, raw
            element.clear()
    except (ET.ParseError, ValueError) as exc:
        raise ReaderError("INVALID_XML_DOCUMENT", str(exc)) from exc


def iter_sqlite(path: Path, *, tables: Sequence[str], max_rows: int = 1_000_000):
    with path.open("rb") as handle:
        if handle.read(16) != b"SQLite format 3\x00":
            raise ReaderError("INVALID_SQLITE_DATABASE", "missing SQLite format 3 header")
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    count = 0
    try:
        connection = sqlite3.connect(uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            existing = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table in tables:
                if table not in existing:
                    raise ReaderError("UNSUPPORTED_SOURCE_SCHEMA", f"required SQLite table absent: {table}")
                quoted = '"' + table.replace('"', '""') + '"'
                connection.execute("PRAGMA query_only=ON")
                connection.execute("PRAGMA trusted_schema=OFF")
                for ordinal, row in enumerate(connection.execute(f"SELECT * FROM {quoted}"), 1):
                    count += 1
                    if count > max_rows:
                        raise ReaderError("SOURCE_FILE_TOO_LARGE", f"SQLite row limit {max_rows} exceeded")
                    value = dict(row)
                    primary_key = value.get("rowid", value.get("id", ordinal))
                    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
                    yield {"kind": "sqlite_row", "table": table, "primary_key": str(primary_key)}, value, raw
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise ReaderError("INVALID_SQLITE_DATABASE", str(exc)) from exc
