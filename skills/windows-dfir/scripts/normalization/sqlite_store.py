from __future__ import annotations

import base64
import datetime as dt
import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Iterable

from . import APPLICATION_VERSION, DB_SCHEMA_VERSION
from .errors import NormalizationError
from .util import canonical_json, now_iso

HERE = Path(__file__).resolve().parent
MIGRATIONS = HERE / "migrations"

PRAGMAS = (
    "PRAGMA foreign_keys=ON",
    "PRAGMA journal_mode=DELETE",
    "PRAGMA synchronous=FULL",
    "PRAGMA busy_timeout=5000",
    "PRAGMA temp_store=MEMORY",
)


def connect(db_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    try:
        if readonly:
            uri = db_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
        else:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        for pragma in PRAGMAS:
            if readonly and "journal_mode" in pragma:
                continue
            conn.execute(pragma)
        return conn
    except sqlite3.Error as exc:
        raise NormalizationError("DATABASE_ERROR", f"Cannot open SQLite database {db_path}: {exc}", 5) from exc


def _backup(conn: sqlite3.Connection, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    target = sqlite3.connect(path)
    try:
        conn.backup(target)
    finally:
        target.close()


def migrate(conn: sqlite3.Connection, db_path: Path) -> list[str]:
    current = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if current > DB_SCHEMA_VERSION:
        raise NormalizationError("UNSUPPORTED_DATABASE_SCHEMA", f"Database schema {current} is newer than supported {DB_SCHEMA_VERSION}", 4)
    backups: list[str] = []
    existing_objects = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchone()[0]
    if current < DB_SCHEMA_VERSION and existing_objects:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = db_path.parent / "backups" / f"case.sqlite3.schema-v{current}.{stamp}.bak"
        _backup(conn, backup)
        backups.append(str(backup))
    for version in range(current + 1, DB_SCHEMA_VERSION + 1):
        matches = sorted(MIGRATIONS.glob(f"{version:03d}_*.sql"))
        if len(matches) != 1:
            raise NormalizationError("DATABASE_ERROR", f"Expected exactly one migration for version {version}, found {len(matches)}", 5)
        migration = matches[0]
        sql = migration.read_text(encoding="utf-8")
        try:
            conn.executescript(sql)
        except sqlite3.Error as exc:
            conn.rollback()
            raise NormalizationError("DATABASE_ERROR", f"Migration {version} failed: {exc}", 5) from exc
    return backups


def verify_case(conn: sqlite3.Connection, case_id: str) -> None:
    rows = conn.execute("SELECT DISTINCT case_id FROM ingestions LIMIT 2").fetchall()
    if rows and (len(rows) != 1 or rows[0][0] != case_id):
        raise NormalizationError("CASE_ISOLATION_VIOLATION", f"Database belongs to another case, not {case_id}", 3)


def existing_ingestion(conn: sqlite3.Connection, case_id: str, run_id: str, parser_id: str,
                       parser_version: str, schema_version: str):
    return conn.execute(
        """SELECT * FROM ingestions WHERE case_id=? AND run_id=? AND parser_id=?
           AND parser_version=? AND normalized_schema_version=?
           ORDER BY ended_at DESC, ingestion_id DESC LIMIT 1""",
        (case_id, run_id, parser_id, parser_version, schema_version),
    ).fetchone()


def latest_for_run_parser(conn: sqlite3.Connection, case_id: str, run_id: str, parser_id: str):
    return conn.execute(
        "SELECT * FROM ingestions WHERE case_id=? AND run_id=? AND parser_id=? ORDER BY ended_at DESC, ingestion_id DESC LIMIT 1",
        (case_id, run_id, parser_id),
    ).fetchone()


RECORD_COLUMNS = (
    "ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "case_job_id",
    "record_type", "record_subtype", "artifact_type", "event_id", "evidence_status", "source_output_id",
    "source_index", "source_locator_json", "primary_timestamp_utc", "primary_timestamp_raw",
    "time_quality", "timezone_source", "host_id", "hostname", "user_name", "sid", "pid",
    "process_guid", "parent_pid", "path_raw", "path_normalized", "file_name", "extension",
    "hash_md5", "hash_sha1", "hash_sha256", "hash_ssdeep", "src_ip", "src_port", "dst_ip",
    "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json",
)

PROMOTED = {
    "timestamp_utc": "primary_timestamp_utc", "timestamp_raw": "primary_timestamp_raw",
    "timestamp_source_tz": "timezone_source", "host": "hostname", "user": "user_name",
    "path": "path_raw", "ip": "src_ip", "status": "evidence_status",
}


def insert_record(conn: sqlite3.Connection, ingestion_id: str, case_id: str, run_id: str,
                  case_job_id: str | None, source_output_id: str, record: dict) -> None:
    common = record.get("common") if isinstance(record.get("common"), dict) else {}
    values = {
        "ingestion_id": ingestion_id, "record_id": record["record_id"],
        "source_record_id": record["source_record_id"], "case_id": case_id, "run_id": run_id,
        "case_job_id": case_job_id, "record_type": record["record_type"],
        "record_subtype": record.get("record_subtype", ""), "artifact_type": record.get("artifact_type", ""),
        "evidence_status": record.get("evidence_status", record.get("status", "parsed_evidence")),
        "source_output_id": source_output_id, "source_index": record.get("source_record_index"),
        "source_locator_json": canonical_json(record["source_locator"]),
        "primary_timestamp_utc": record.get("timestamp_utc"), "primary_timestamp_raw": record.get("timestamp_raw"),
        "time_quality": record.get("time_quality"), "timezone_source": record.get("timestamp_source_tz"),
        "attributes_json": canonical_json(record.get("attributes", {})),
        "warnings_json": canonical_json(record.get("warnings", [])),
    }
    for name in RECORD_COLUMNS:
        if name not in values:
            values[name] = record.get(name, common.get(name))
    placeholders = ",".join("?" for _ in RECORD_COLUMNS)
    conn.execute(f"INSERT INTO records({','.join(RECORD_COLUMNS)}) VALUES({placeholders})", tuple(values[c] for c in RECORD_COLUMNS))
    for evidence_id in record.get("evidence_ids", []):
        conn.execute("INSERT INTO record_evidence VALUES(?,?,?,?)", (ingestion_id, record["record_id"], evidence_id, "source"))
    for ordinal, item in enumerate(record.get("timestamps", [])):
        conn.execute(
            "INSERT INTO record_times VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ingestion_id, record["record_id"], ordinal, item.get("semantic", "unknown"), item.get("source_field"),
             item.get("raw"), item.get("utc"), item.get("offset_minutes"), item.get("timezone_name"), item.get("epoch"),
             item.get("precision"), item.get("quality"), item.get("conversion_status", "not_applicable"), item.get("assumption")),
        )
    for ordinal, item in enumerate(record.get("entities", [])):
        conn.execute("INSERT INTO record_entities VALUES(?,?,?,?,?,?,?)",
                     (ingestion_id, record["record_id"], ordinal, item.get("entity_type", "unknown"), item.get("role", ""),
                      item.get("value_raw"), item.get("value_normalized")))
    field_ordinals = {}
    for field_name, raw in sorted(record.get("attributes", {}).items()):
        items = raw if isinstance(raw, list) else [raw]
        normalized_name = str(field_name).casefold()
        start_ordinal = field_ordinals.get(normalized_name, 0)
        for item_ordinal, value in enumerate(items):
            ordinal = start_ordinal + item_ordinal
            sqlite_int_range = isinstance(value, int) and not isinstance(value, bool) and -(2 ** 63) <= value <= (2 ** 63) - 1
            value_type = ("null" if value is None else "boolean" if isinstance(value, bool)
                          else "integer" if isinstance(value, int) and sqlite_int_range
                          else "text" if isinstance(value, int)
                          else "real" if isinstance(value, float)
                          else "object" if isinstance(value, (dict, list)) else "text")
            conn.execute(
                "INSERT INTO record_fields VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (ingestion_id, record["record_id"], normalized_name, str(field_name), value_type,
                 value if isinstance(value, str) else (str(value) if isinstance(value, int) else canonical_json(value) if isinstance(value, (dict, list)) else None),
                 value if sqlite_int_range else None,
                 value if isinstance(value, float) else None, int(value) if isinstance(value, bool) else None,
                 canonical_json(value), ordinal),
            )
        field_ordinals[normalized_name] = start_ordinal + len(items)


QUERY_VIEWS = {
    "latest": "v_latest_records", "timeline": "v_timeline", "windows-events": "v_windows_events",
    "detections": "v_detections", "filesystem": "v_filesystem", "registry": "v_registry",
    "execution": "v_execution_artifacts", "browser": "v_browser", "network": "v_network", "iocs": "v_iocs",
}
FILTER_FIELDS = {
    "ingestion_id", "record_id", "run_id", "record_type", "record_subtype", "artifact_type", "evidence_status",
    "primary_timestamp_utc", "hostname", "user_name", "sid", "pid", "path_normalized", "hash_sha256", "event_id",
    "src_ip", "dst_ip", "domain", "url", "action",
}
SORT_FIELDS = {"primary_timestamp_utc", "record_id", "record_type", "hostname", "path_normalized", "domain"}


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor.encode("ascii") + b"===").decode("utf-8"))
        offset = int(value["offset"])
    except Exception as exc:
        raise NormalizationError("INVALID_CURSOR", "Invalid pagination cursor") from exc
    if offset < 0 or offset > 10_000_000:
        raise NormalizationError("INVALID_CURSOR", "Pagination cursor is out of range")
    return offset


def query_records(conn: sqlite3.Connection, view: str, filters: list[dict], limit: int = 100,
                  cursor: str | None = None, sort: str = "primary_timestamp_utc", descending: bool = False) -> dict:
    if view not in QUERY_VIEWS:
        raise NormalizationError("INVALID_QUERY", f"Unknown view: {view}")
    if limit < 1 or limit > 1000:
        raise NormalizationError("INVALID_QUERY", "limit must be 1..1000")
    if sort not in SORT_FIELDS:
        raise NormalizationError("INVALID_QUERY", f"Unsupported sort field: {sort}")
    where, params = [], []
    for item in filters:
        field, op, value = item.get("field"), item.get("op", "eq"), item.get("value")
        if field not in FILTER_FIELDS:
            raise NormalizationError("INVALID_QUERY", f"Unsupported filter field: {field}")
        if op in {"eq", "ne", "gte", "lte"}:
            sql_op = {"eq": "=", "ne": "!=", "gte": ">=", "lte": "<="}[op]
            where.append(f"{field} {sql_op} ?")
            params.append(value)
        elif op in {"contains", "prefix"}:
            text = str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append(f"{field} LIKE ? ESCAPE '\\'")
            params.append(("%" + text + "%") if op == "contains" else (text + "%"))
        elif op == "in" and isinstance(value, list) and 1 <= len(value) <= 100:
            where.append(f"{field} IN ({','.join('?' for _ in value)})")
            params.extend(value)
        else:
            raise NormalizationError("INVALID_QUERY", f"Unsupported operator/value: {op}")
    offset = _decode_cursor(cursor)
    columns = ",".join(RECORD_COLUMNS)
    sql = f"SELECT {columns} FROM {QUERY_VIEWS[view]}" + (" WHERE " + " AND ".join(where) if where else "")
    sql += f" ORDER BY {sort} {'DESC' if descending else 'ASC'}, record_id {'DESC' if descending else 'ASC'} LIMIT ? OFFSET ?"
    rows = [dict(row) for row in conn.execute(sql, (*params, limit + 1, offset)).fetchall()]
    more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = None
    if more:
        next_cursor = base64.urlsafe_b64encode(json.dumps({"offset": offset + limit}, separators=(",", ":")).encode()).decode().rstrip("=")
    for row in rows:
        for key in ("source_locator_json", "attributes_json", "warnings_json"):
            row[key[:-5] if key.endswith("_json") else key] = json.loads(row.pop(key))
    return {"records": rows, "count": len(rows), "next_cursor": next_cursor}


def aggregate(conn: sqlite3.Connection, view: str, group_by: str, filters: list[dict], limit: int = 100) -> dict:
    if view not in QUERY_VIEWS or group_by not in FILTER_FIELDS or limit < 1 or limit > 500:
        raise NormalizationError("INVALID_QUERY", "Invalid aggregation view, group_by, or limit")
    where, params = [], []
    for item in filters:
        field, op, value = item.get("field"), item.get("op", "eq"), item.get("value")
        if field not in FILTER_FIELDS or op != "eq":
            raise NormalizationError("INVALID_QUERY", "Aggregations accept only bounded eq filters")
        where.append(f"{field}=?"); params.append(value)
    sql = f"SELECT {group_by} AS value, COUNT(*) AS count FROM {QUERY_VIEWS[view]}"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += f" GROUP BY {group_by} ORDER BY count DESC, value LIMIT ?"
    return {"groups": [dict(row) for row in conn.execute(sql, (*params, limit)).fetchall()]}


def restore_backup(db_path: Path, backup_path: Path) -> None:
    if not backup_path.is_file():
        raise NormalizationError("BACKUP_NOT_FOUND", f"Backup not found: {backup_path}")
    check = sqlite3.connect(f"file:{backup_path.resolve()}?mode=ro", uri=True)
    try:
        result = check.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise NormalizationError("INVALID_BACKUP", f"Backup integrity check failed: {result}", 5)
    finally:
        check.close()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_name(db_path.name + ".restore.tmp")
    shutil.copy2(backup_path, tmp)
    os.replace(tmp, db_path)
