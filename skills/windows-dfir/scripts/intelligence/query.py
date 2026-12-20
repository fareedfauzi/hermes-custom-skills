from __future__ import annotations

import hashlib
import json
import sqlite3

from .common import IntelligenceError, bounded_limit, decode_cursor, encode_cursor
from .store import connect_source_ro

FAMILY_TYPES = {
    "event": "windows_event_log", "detection": "windows_event_detection", "process": "execution",
    "file": "filesystem", "registry": "registry", "network": "network", "browser": "browser",
}

QUERY_COLUMNS = ["ingestion_id","record_id","record_type","record_subtype","artifact_type","event_id",
                 "evidence_status","timestamp_utc","timestamp_raw","time_quality","timezone_source",
                 "host_id","hostname","user_name","sid","pid","process_guid","parent_pid","path_raw",
                 "path_normalized","hash_sha256","src_ip","dst_ip","domain","url","action","summary",
                 "attributes_json","evidence_ids_json","evidence_roots_json","source_tools_json"]


def _row_public(row):
    obj = {k: row[k] for k in QUERY_COLUMNS}
    obj["record_ref"] = {"ingestion_id": row["ingestion_id"], "record_id": row["record_id"]}
    for k in ("attributes_json", "evidence_ids_json", "evidence_roots_json", "source_tools_json"):
        try:
            obj[k[:-5]] = json.loads(obj.pop(k))
        except Exception:
            obj[k[:-5]] = {} if k == "attributes_json" else []
    return obj


def verify_source_case(source_conn, case_id):
    try:
        rows = source_conn.execute("SELECT DISTINCT case_id FROM ingestions LIMIT 2").fetchall()
    except sqlite3.Error as exc:
        raise IntelligenceError("SOURCE_SCHEMA_UNSUPPORTED", "normalized case database lacks expected schema", 4) from exc
    if not rows or any(r[0] != case_id for r in rows):
        raise IntelligenceError("CASE_ISOLATION_VIOLATION", "normalized database case_id does not match requested case", 3)


def source_fingerprint(source_db):
    digest = hashlib.sha256()
    with open(source_db, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _next_source_batch(source_conn, case_id, after, limit, evidence_root_map=None):
    """Stream latest records by composite key; never mutate source database."""
    clauses = ["i.case_id=?",
               "i.ingestion_id=(SELECT i2.ingestion_id FROM ingestions i2 WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id ORDER BY i2.ended_at DESC, i2.ingestion_id DESC LIMIT 1)"]
    params = [case_id]
    if after:
        clauses.append("(r.ingestion_id>? OR (r.ingestion_id=? AND r.record_id>?))")
        params += [after[0], after[0], after[1]]
    where = " AND ".join(clauses)
    sql = f"""
      SELECT r.*, i.tool_id, i.parser_id, i.run_id
      FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
      WHERE {where}
      ORDER BY r.ingestion_id, r.record_id LIMIT ?
    """
    rows = source_conn.execute(sql, params + [limit]).fetchall()
    # Deduplicate by composite identity and attach provenance/evidence.
    out = []
    seen = set()
    for r in rows:
        key = (r["ingestion_id"], r["record_id"])
        if key in seen:
            continue
        seen.add(key)
        d = dict(r)
        iid, rid = r["ingestion_id"], r["record_id"]
        ev = source_conn.execute("SELECT evidence_id FROM record_evidence WHERE ingestion_id=? AND record_id=? ORDER BY evidence_id,role", key).fetchall()
        ev_ids = [x["evidence_id"] for x in ev]
        inputs = source_conn.execute(
            "SELECT so.ingestion_id, so.sha256, so.source_output_id, i2.tool_id FROM source_outputs so JOIN ingestions i2 ON i2.ingestion_id=so.ingestion_id WHERE so.ingestion_id=? ORDER BY so.source_output_id LIMIT 100",
            (iid,)).fetchall()
        if evidence_root_map:
            root_hashes = sorted({(evidence_root_map.get(e) or "") for e in ev_ids if evidence_root_map.get(e)})
            if not root_hashes:
                root_hashes = sorted({x["sha256"] for x in inputs})
        else:
            root_hashes = sorted({x["sha256"] for x in inputs})
        tools = sorted({x["tool_id"] for x in inputs})
        d["evidence_ids"] = sorted(set(ev_ids))
        d["evidence_roots"] = root_hashes
        d["source_tools"] = tools
        d["evidence_status"] = d.get("evidence_status") or "parsed_evidence"
        out.append(d)
    return out


def next_index_batch(source_conn, case_id, after, limit, evidence_root_map=None):
    return _next_source_batch(source_conn, case_id, after, limit, evidence_root_map)


def source_total(source_conn, case_id):
    row = source_conn.execute("""
      SELECT COUNT(*)
      FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
      WHERE i.case_id=?
        AND i.ingestion_id=(SELECT i2.ingestion_id FROM ingestions i2
          WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id
          ORDER BY i2.ended_at DESC, i2.ingestion_id DESC LIMIT 1)
    """, (case_id,)).fetchone()
    return int(row[0])


def _record_entities(row, attrs):
    out = []
    def add(et, val, role=""):
        if val not in (None, ""):
            out.append((et, str(val).strip(), role))
    add("host", row["hostname"], "hostname")
    if row["sid"]:
        add("user", row["sid"], "sid")
    if row["user_name"]:
        add("user", row["user_name"], "user_name")
    add("process_guid", row["process_guid"], "process")
    if row["pid"] is not None:
        add("pid", str(row["pid"]), "pid")
    add("path", row["path_normalized"] or row["path_raw"], "path")
    for h in ("hash_sha256", "hash_sha1", "hash_md5"):
        add("hash", row[h], h)
    add("ip", row["src_ip"], "src_ip")
    add("ip", row["dst_ip"], "dst_ip")
    add("domain", row["domain"], "domain")
    add("url", row["url"], "url")
    for key in ("SubjectUserName", "TargetUserName", "AccountName", "UserName", "User"):
        if attrs.get(key):
            add("user", attrs[key], key)
    for key in ("TargetUserSid", "SubjectUserSid"):
        if attrs.get(key):
            add("user", attrs[key], key)
    for key in ("HostName", "Computer", "ComputerName"):
        if attrs.get(key):
            add("host", attrs[key], key)
    for key in ("FileName", "Image", "TargetFilename", "Path"):
        if attrs.get(key):
            add("path", attrs[key], key)
    # Normalize path separators and case for index lookups.
    normed = []
    for et, val, role in out:
        if et == "path":
            val = val.replace("/", "\\").lower()
        elif et == "host":
            val = val.lower()
        elif et == "user":
            val = val.casefold()
        normed.append((et, val, role))
    return normed


def build_search_text(row, attrs):
    parts = []
    for k in ("summary","hostname","user_name","sid","path_raw","path_normalized","file_name","domain","url",
              "src_ip","dst_ip","action","hash_sha256","hash_sha1","hash_md5","process_guid","record_type",
              "record_subtype","artifact_type","event_id"):
        if row[k] not in (None, ""):
            parts.append(str(row[k]))
    for k, v in sorted(attrs.items()):
        if isinstance(v, (str, int, float)) and v not in (None, ""):
            parts.append(f"{k}={v}")
    return " ".join(parts)[:20000]


DIGEST_FIELDS = ("record_type", "record_subtype", "artifact_type", "event_id", "evidence_status",
                 "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "hostname", "user_name",
                 "sid", "pid", "process_guid", "path_normalized", "hash_sha256", "src_ip", "dst_ip",
                 "domain", "url", "action", "summary", "attributes_json")


def row_digest(row) -> str:
    """Lightweight row-level digest for source change detection (no evidence mutation)."""
    if hasattr(row, "keys"):
        row = {k: row[k] for k in row.keys()}
    payload = []
    for field in DIGEST_FIELDS:
        value = row.get(field)
        if field == "attributes_json" and not isinstance(value, str):
            value = json.dumps(value or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        payload.append(value)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str,
                                     ensure_ascii=False).encode()).hexdigest()


def _store_row_hash(intel, row):
    intel.execute("INSERT OR REPLACE INTO source_record_hashes VALUES(?,?,?)",
                  (row["ingestion_id"], row["record_id"], row_digest(row)))


def _insert_indexed_record(intel, row, attrs_raw, attrs, search_text):
    cur = intel.execute("""INSERT OR IGNORE INTO indexed_records(
      ingestion_id,record_id,source_record_id,record_type,record_subtype,artifact_type,event_id,evidence_status,
      timestamp_utc,timestamp_raw,time_quality,timezone_source,host_id,hostname,user_name,sid,pid,process_guid,parent_pid,
      path_raw,path_normalized,hash_sha256,src_ip,dst_ip,domain,url,action,summary,attributes_json,
      evidence_ids_json,evidence_roots_json,source_tools_json,search_text)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
      row["ingestion_id"], row["record_id"], row["source_record_id"], row["record_type"], row["record_subtype"], row["artifact_type"], row["event_id"], row["evidence_status"],
      row["primary_timestamp_utc"], row["primary_timestamp_raw"], row["time_quality"], row["timezone_source"],
      row["host_id"], row["hostname"], row["user_name"], row["sid"], row["pid"], row["process_guid"], row["parent_pid"],
      row["path_raw"], row["path_normalized"], row["hash_sha256"], row["src_ip"], row["dst_ip"], row["domain"], row["url"], row["action"],
      row["summary"] or "", attrs_raw, json.dumps(row["evidence_ids"]), json.dumps(row["evidence_roots"]),
      json.dumps(row["source_tools"]), search_text))
    return cur


def upsert_record_with_backend(intel, row, *, bulk=False, backend=None, attrs_raw=None, attrs=None, search_text=None):
    """Insert one indexed record and entities; deterministic digest recorded for change detection."""
    if attrs is None:
        attrs_raw = attrs_raw if attrs_raw is not None else (
            row["attributes_json"] if isinstance(row["attributes_json"], str) else json.dumps(row["attributes_json"] or {}))
        try:
            attrs = json.loads(attrs_raw)
        except Exception:
            attrs = {}
    else:
        attrs_raw = attrs_raw if attrs_raw is not None else json.dumps(attrs, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if search_text is None:
        search_text = build_search_text(row, attrs)
    iid, rid = row["ingestion_id"], row["record_id"]
    if not bulk:
        existing = intel.execute("SELECT row_id FROM indexed_records WHERE ingestion_id=? AND record_id=?", (iid, rid)).fetchone()
        if existing:
            return False, None
    cur = _insert_indexed_record(intel, row, attrs_raw, attrs, search_text)
    if cur.rowcount == 0 or cur.lastrowid is None:
        return False, None
    row_id = cur.lastrowid
    if backend is None:
        r = intel.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()
        backend = r[0] if r else "like"
    if backend == "fts5":
        intel.execute("INSERT INTO records_fts(rowid,search_text) VALUES(?,?)", (row_id, search_text))
    entities = _record_entities(row, attrs)
    if entities:
        intel.executemany("INSERT OR IGNORE INTO entities VALUES(?,?,?,?,?,?)",
                          [(et, val.casefold(), val, role, iid, rid) for et, val, role in entities])
    _store_row_hash(intel, row)
    return True, row_id


def bulk_upsert_record(intel, row, backend=None):
    return upsert_record_with_backend(intel, row, bulk=True, backend=backend)


def upsert_record(intel, row):
    return upsert_record_with_backend(intel, row, bulk=False)


def search_records(intel, query=None, text=None, host=None, record_type=None, entity_type=None, entity_value=None,
                   start=None, end=None, limit=100, cursor=None, include_untimed=False):
    limit = bounded_limit(limit)
    if query is not None:
        raise IntelligenceError("ARBITRARY_SQL_FORBIDDEN", "arbitrary SQL/query strings are not supported")
    filters = []
    params = []
    if text:
        backend = intel.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()[0]
        terms = [t for t in str(text).strip()[:512].split() if t]
        if not terms:
            return {"count": 0, "records": [], "next_cursor": None, "search_backend": backend}
        if backend == "fts5":
            # Escape FTS5 syntax: quote each term so operators like OR, *, quotes and NEAR are inert.
            fts = []
            for term in terms:
                safe = term.replace('"', '""')
                fts.append(f'"{safe}"')
            filters.append("ir.row_id IN (SELECT rowid FROM records_fts WHERE records_fts MATCH ?)")
            params.append(" AND ".join(fts))
        else:
            for term in terms:
                esc = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                filters.append("ir.search_text LIKE ? ESCAPE '\\'")
                params.append(f"%{esc}%")
    if host:
        filters.append("lower(ir.hostname)=?")
        params.append(str(host).casefold())
    if record_type:
        filters.append("(ir.record_type=? OR ir.record_subtype=?)")
        params += [record_type, record_type]
    if start:
        filters.append("ir.timestamp_utc>=?")
        params.append(start)
    if end:
        filters.append("ir.timestamp_utc<=?")
        params.append(end)
    if not include_untimed and (start or end):
        filters.append("ir.timestamp_utc IS NOT NULL")
    if entity_type or entity_value:
        if not (entity_type and entity_value):
            raise IntelligenceError("INVALID_ENTITY_FILTER", "entity_type and entity_value are both required")
        value = str(entity_value).strip().casefold()
        if entity_type == "path":
            value = value.replace("/", "\\").lower()
        filters.append("EXISTS(SELECT 1 FROM entities e WHERE e.ingestion_id=ir.ingestion_id AND e.record_id=ir.record_id AND e.entity_type=? AND e.value_normalized=?)")
        params += [entity_type, value]
    after = decode_cursor(cursor, "search", 2)
    if after:
        filters.append("(ir.ingestion_id>? OR (ir.ingestion_id=? AND ir.record_id>?))")
        params += [after[0], after[0], after[1]]
    where = (" WHERE " + " AND ".join(filters)) if filters else ""
    sql = f"""SELECT * FROM indexed_records ir{where}
      ORDER BY ir.ingestion_id ASC, ir.record_id ASC LIMIT ?"""
    rows = intel.execute(sql, params + [limit + 1]).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    out = [_row_public(r) for r in rows]
    next_cursor = encode_cursor("search", [rows[-1]["ingestion_id"], rows[-1]["record_id"]]) if more and rows else None
    backend = intel.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()[0]
    return {"count": len(out), "records": out, "next_cursor": next_cursor, "search_backend": backend, "bounded_limit": limit}


def timeline_rows(intel, host=None, start=None, end=None, include_untimed=False, limit=100, cursor=None):
    limit = bounded_limit(limit)
    filters = []
    params = []
    if not include_untimed:
        filters.append("timestamp_utc IS NOT NULL")
    if host:
        filters.append("lower(hostname)=?")
        params.append(str(host).casefold())
    if start:
        filters.append("timestamp_utc>=?")
        params.append(start)
    if end:
        filters.append("timestamp_utc<=?")
        params.append(end)
    after = decode_cursor(cursor, "timeline", 3)
    if after:
        # NULL timestamps sort before non-NULL in SQLite ORDER BY ASC.
        filters.append("((timestamp_utc IS NULL AND ? IS NOT NULL) OR (timestamp_utc IS ? AND (ingestion_id>? OR (ingestion_id=? AND record_id>?))))")
        params += [after[0], after[0], after[1], after[1], after[2]]
    where = (" WHERE " + " AND ".join(filters)) if filters else ""
    rows = intel.execute(f"""SELECT * FROM indexed_records{where}
      ORDER BY timestamp_utc ASC, ingestion_id ASC, record_id ASC LIMIT ?""", params + [limit + 1]).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    events = []
    for r in rows:
        item = _row_public(r)
        item["timestamp_utc"] = r["timestamp_utc"]
        item["timestamp_uncertain"] = r["timestamp_utc"] is None or (r["time_quality"] or "").lower() in ("unknown", "inferred", "low")
        events.append(item)
    nxt = encode_cursor("timeline", [rows[-1]["timestamp_utc"], rows[-1]["ingestion_id"], rows[-1]["record_id"]]) if more and rows else None
    return {"count": len(events), "events": events, "next_cursor": nxt, "bounded_limit": limit, "untimed_included": bool(include_untimed)}


def entity_index_rows(intel, entity_type=None, value=None, limit=100, cursor=None):
    limit = bounded_limit(limit)
    filters, params = [], []
    if entity_type:
        filters.append("entity_type=?")
        params.append(entity_type)
    if value is not None:
        filters.append("value_normalized=?")
        v = str(value).strip().casefold()
        if entity_type == "path":
            v = v.replace("/", "\\").lower()
        params.append(v)
    after = decode_cursor(cursor, "entity", 2)
    if after:
        filters.append("(ingestion_id>? OR (ingestion_id=? AND record_id=?))")
        params += [after[0], after[0], after[1]]
    where = (" WHERE " + " AND ".join(filters)) if filters else ""
    rows = intel.execute(f"""SELECT DISTINCT entity_type,value_normalized,value_raw,ingestion_id,record_id FROM entities{where}
      ORDER BY ingestion_id,record_id LIMIT ?""", params + [limit + 1]).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    records = []
    for r in rows:
        ir = intel.execute("SELECT * FROM indexed_records WHERE ingestion_id=? AND record_id=?", (r["ingestion_id"], r["record_id"])).fetchone()
        if ir:
            public = _row_public(ir)
            public["matched_entity"] = {"type": r["entity_type"], "value_normalized": r["value_normalized"]}
            records.append(public)
    nxt = encode_cursor("entity", [rows[-1]["ingestion_id"], rows[-1]["record_id"]]) if more and rows else None
    return {"count": len(records), "records": records, "next_cursor": nxt, "bounded_limit": limit}
